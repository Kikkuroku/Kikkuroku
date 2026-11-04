//! A failover after which the database's address still leads to a standby for a while, as a
//! cached DNS answer does: the store refuses the standby's connections and works again, without
//! a restart, once the address leads to the primary.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kc_storage::{Page, Store};
use kc_storage_postgres::{PgStore, PoolSettings};
use sqlx::PgPool;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{GenericImage, ImageExt};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use url::Url;

use super::{assert_unavailable, create_tenant};
use crate::support::{LABEL, LABEL_VALUE, POSTGRES_TAG, SHARED_SERVER, database_on};

const IMAGE: &str = "postgres";
const PORT: u16 = 5432;
const PRIMARY: &str = "PRIMARY";
/// Lets the standby stream the primary's write-ahead log.
const REPLICATION_ACCESS: &str =
    "echo 'host replication all all scram-sha-256' >> \"$PGDATA/pg_hba.conf\"\n";
const INIT_SCRIPT: &str = "/docker-entrypoint-initdb.d/replication.sh";
/// Clones the primary and follows it as a hot standby.
const FOLLOW: &str = "until pg_basebackup -h \"$PRIMARY\" -U postgres -D /tmp/standby -R -X stream; do sleep 1; done; exec postgres -D /tmp/standby";
const FOLLOWING: &str = "database system is ready to accept read-only connections";
const ACQUIRE: Duration = Duration::from_secs(2);
const CATCH_UP: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(100);

/// The database's address: forwards each new connection to the server it leads to now.
struct Address {
    port: u16,
    target: Arc<Mutex<SocketAddr>>,
    forwarded: Arc<Mutex<Vec<AbortHandle>>>,
}

impl Address {
    async fn leading_to(target: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Arc::new(Mutex::new(target));
        let forwarded = Arc::new(Mutex::new(Vec::new()));
        let (leads_to, open) = (Arc::clone(&target), Arc::clone(&forwarded));
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let to = *leads_to.lock().unwrap();
                let forwarding = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(to).await {
                        copy_bidirectional(&mut inbound, &mut outbound).await.ok();
                    }
                });
                open.lock().unwrap().push(forwarding.abort_handle());
            }
        });
        Self {
            port,
            target,
            forwarded,
        }
    }

    /// New connections go to `target`; open ones stay where they are.
    fn lead_to(&self, target: SocketAddr) {
        *self.target.lock().unwrap() = target;
    }

    /// Ends every open connection, as a failover does.
    fn drop_connections(&self) {
        self.forwarded
            .lock()
            .unwrap()
            .drain(..)
            .for_each(|forwarding| forwarding.abort());
    }
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn admin_url(server: SocketAddr) -> Url {
    Url::parse(&format!("postgres://postgres:postgres@{server}/postgres")).unwrap()
}

/// Waits until `standby` replayed everything `primary` wrote so far.
#[expect(
    clippy::disallowed_methods,
    reason = "write-ahead log positions are compared as pg_lsn, which sea-query cannot cast to"
)]
async fn caught_up(primary: SocketAddr, standby: SocketAddr) {
    let primary = PgPool::connect(admin_url(primary).as_str()).await.unwrap();
    let standby = PgPool::connect(admin_url(standby).as_str()).await.unwrap();
    let written: String = sqlx::query_scalar("SELECT pg_current_wal_lsn()::text")
        .fetch_one(&primary)
        .await
        .unwrap();
    tokio::time::timeout(CATCH_UP, async {
        while !sqlx::query_scalar::<_, bool>("SELECT pg_last_wal_replay_lsn() >= $1::pg_lsn")
            .bind(&written)
            .fetch_one(&standby)
            .await
            .unwrap()
        {
            tokio::time::sleep(POLL).await;
        }
    })
    .await
    .expect("the standby caught up");
}

#[tokio::test]
async fn an_address_leading_to_a_standby_fails_until_it_leads_to_the_primary() {
    if std::env::var(SHARED_SERVER).is_ok() {
        return;
    }
    let primary = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_label(LABEL, LABEL_VALUE)
        .with_copy_to(INIT_SCRIPT, REPLICATION_ACCESS.as_bytes().to_vec())
        .start()
        .await
        .expect("start the primary");
    let standby = GenericImage::new(IMAGE, POSTGRES_TAG)
        .with_entrypoint("sh")
        .with_exposed_port(PORT.tcp())
        .with_wait_for(WaitFor::message_on_stderr(FOLLOWING))
        .with_cmd(["-c", FOLLOW])
        .with_user(IMAGE)
        .with_label(LABEL, LABEL_VALUE)
        .with_env_var(
            PRIMARY,
            primary.get_bridge_ip_address().await.unwrap().to_string(),
        )
        .with_env_var("PGPASSWORD", IMAGE)
        .start()
        .await
        .expect("start the standby");
    let primary_at = local(primary.get_host_port_ipv4(PORT.tcp()).await.unwrap());
    let standby_at = local(standby.get_host_port_ipv4(PORT.tcp()).await.unwrap());

    let address = Address::leading_to(primary_at).await;
    let mut url = Url::parse(&database_on(&admin_url(primary_at)).await).unwrap();
    url.set_port(Some(address.port)).unwrap();
    let settings = PoolSettings {
        max_connections: 2,
        acquire_timeout: ACQUIRE,
        ..PoolSettings::default()
    };
    let store = PgStore::connect(url.as_str(), &settings).await.unwrap();
    store.migrate().await.unwrap();
    create_tenant(&store, "acme").await.unwrap();
    caught_up(primary_at, standby_at).await;

    address.lead_to(standby_at);
    address.drop_connections();
    assert_unavailable(&create_tenant(&store, "beta").await.unwrap_err());
    let sys = store.begin_system().await.unwrap();
    assert_unavailable(&sys.tenants().list(Page::new(0, 1)).await.unwrap_err());
    drop(sys);

    address.lead_to(primary_at);
    create_tenant(&store, "beta").await.unwrap();
}
