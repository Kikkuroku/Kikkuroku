use std::sync::Arc;

use reqwest::ClientBuilder;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::destinations::Destinations;

/// The port names are resolved with; the client connects to the URL's.
const ANY_PORT: u16 = 0;

impl Destinations {
    /// `builder` connecting only to allowed addresses: names resolve to those alone and no
    /// proxy resolves them instead. Addresses in URLs are not resolved, so requests check them
    /// first ([`Destinations::allows_host`]).
    pub fn confine(&self, builder: ClientBuilder) -> ClientBuilder {
        builder.no_proxy().dns_resolver(Arc::new(self.clone()))
    }
}

impl Resolve for Destinations {
    fn resolve(&self, name: Name) -> Resolving {
        let destinations = self.clone();
        Box::pin(async move {
            let addresses = destinations.addresses(name.as_str(), ANY_PORT).await?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const ANSWER: &[u8] = b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n";
    const REQUEST_BYTES: usize = 4096;

    async fn answering() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0; REQUEST_BYTES];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(ANSWER).await;
            }
        });
        port
    }

    fn client(destinations: &Destinations) -> reqwest::Client {
        destinations
            .confine(reqwest::Client::builder().timeout(Duration::from_secs(5)))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn names_reach_allowed_addresses_only() {
        let url = format!("http://localhost:{}/", answering().await);
        let refused = client(&Destinations::default()).get(&url).send().await;
        assert!(refused.is_err());
        let allowed =
            Destinations::new(["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]);
        let answered = client(&allowed).get(&url).send().await.unwrap();
        assert_eq!(answered.status(), reqwest::StatusCode::NO_CONTENT);
    }
}
