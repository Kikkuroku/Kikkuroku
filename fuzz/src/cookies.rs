use cookie::Cookie;
use kc_login::{SsoCookie, Step};
use kc_model::Locale;

/// `data` is a `Cookie` header as browsers send it to the login pages.
pub fn cookies(data: &[u8]) {
    let Ok(header) = std::str::from_utf8(data) else {
        return;
    };
    for cookie in Cookie::split_parse(header).filter_map(Result::ok) {
        let value = cookie.value();
        if let Some(sso) = SsoCookie::parse(value) {
            assert_eq!(
                SsoCookie::parse(&sso.value()).as_ref(),
                Some(&sso),
                "a single sign-on cookie changed on the way back"
            );
            assert!(
                sso.value().starts_with(&sso.session.to_string()),
                "the cookie does not start with its session"
            );
        }
        if let Ok(step) = value.parse::<Step>() {
            assert!(
                step.to_string()
                    .parse::<Step>()
                    .is_ok_and(|again| again == step),
                "a step changed on the way back"
            );
        }
        if let Ok(locale) = Locale::parse(value) {
            assert!(
                Locale::parse(locale.as_str()).is_ok_and(|again| again == locale),
                "a locale changed on the way back"
            );
        }
    }
}
