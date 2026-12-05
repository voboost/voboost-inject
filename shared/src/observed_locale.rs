//! Observe ActivityManager's current Configuration, not persistent properties or this process locale.
use std::time::Duration;

const MAXIMUM: usize = 64 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    English,
    Chinese,
    Russian,
}

pub fn observe() -> Result<Language, String> {
    parse(&configuration()?)
}

fn command(arguments: &[&str]) -> Result<Vec<u8>, String> {
    let out = crate::fixed_process::output(
        "/system/bin/cmd",
        arguments,
        Duration::from_secs(5),
        MAXIMUM,
    )?;
    if !out.status.success() {
        return Err("framework locale command failed".into());
    }
    Ok(out.stdout)
}

fn configuration() -> Result<Vec<u8>, String> {
    command(&["activity", "get-config", "--proto"])
}

fn current_user() -> Result<u32, String> {
    let bytes = command(&["activity", "get-current-user"])?;
    let user = std::str::from_utf8(&bytes)
        .map_err(|_| "invalid Android user")?
        .trim();
    if user.is_empty() || !user.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid Android user".into());
    }
    user.parse::<u32>()
        .map_err(|_| "invalid Android user".into())
}

fn stored_tag(user: u32) -> Result<String, String> {
    let user = user.to_string();
    let bytes = command(&[
        "settings",
        "--user",
        &user,
        "get",
        "system",
        "system_locales",
    ])?;
    String::from_utf8(bytes)
        .map(|value| value.strip_suffix('\n').unwrap_or(&value).to_owned())
        .map_err(|_| "invalid stored locale response".into())
}

/// Observes the same Settings Provider key as the signed helper. Only an
/// exact, stable stock locale needs no configuration write.
pub fn confirms_persisted_stock_locale() -> Result<(), &'static str> {
    read_stock_confirmation(current_user, configuration, stored_tag)
}

fn read_stock_confirmation(
    mut user: impl FnMut() -> Result<u32, String>,
    mut config: impl FnMut() -> Result<Vec<u8>, String>,
    mut stored: impl FnMut(u32) -> Result<String, String>,
) -> Result<(), &'static str> {
    let owner = user().map_err(|_| "current user query failed")?;
    let mut stock_tag = || {
        let bytes = config().map_err(|_| "framework locale query failed")?;
        single_stock_tag(&bytes)
            .map_err(|_| "invalid framework locale")?
            .ok_or("framework locale is not a single stock locale")
    };
    let mut verify_persisted = |expected: &str| {
        let value = stored(owner).map_err(|_| "persisted locale query failed")?;
        if value.is_empty() || value == "null" {
            return Err("persisted locale missing");
        }
        if value != expected {
            return Err("persisted and framework locales differ");
        }
        if user().map_err(|_| "current user query failed")? != owner {
            return Err("current user changed during locale verification");
        }
        Ok(())
    };
    let first = stock_tag()?;
    verify_persisted(&first)?;
    if stock_tag()? != first {
        return Err("framework locale changed during verification");
    }
    verify_persisted(&first)
}

fn varint(bytes: &mut &[u8]) -> Result<u64, String> {
    let mut value = 0u64;
    for i in 0..10 {
        let (&byte, rest) = bytes.split_first().ok_or("truncated locale protobuf")?;
        *bytes = rest;
        if i == 9 && byte > 1 {
            return Err("locale protobuf varint overflow".into());
        }
        value |= u64::from(byte & 127) << (7 * i);
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    Err("locale protobuf varint overflow".into())
}
type ProtoField<'a> = (u64, Option<&'a [u8]>);

fn fields(mut bytes: &[u8]) -> Result<Vec<ProtoField<'_>>, String> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let key = varint(&mut bytes)?;
        let number = key >> 3;
        if number == 0 || number > 0x1fff_ffff {
            return Err("invalid locale protobuf field".into());
        }
        let length = match key & 7 {
            0 => {
                varint(&mut bytes)?;
                result.push((number, None));
                continue;
            }
            1 => 8,
            2 => usize::try_from(varint(&mut bytes)?).map_err(|_| "locale field too large")?,
            5 => 4,
            _ => return Err("unsupported locale protobuf wire type".into()),
        };
        if length > bytes.len() {
            return Err("truncated locale protobuf field".into());
        }
        let (value, rest) = bytes.split_at(length);
        bytes = rest;
        result.push((number, if key & 7 == 2 { Some(value) } else { None }));
    }
    Ok(result)
}
fn one<'a>(fields: &[ProtoField<'a>], number: u64) -> Result<Option<&'a [u8]>, String> {
    let mut found = None;
    for (n, value) in fields {
        if *n == number {
            if found.is_some() {
                return Err("duplicate singular locale field".into());
            }
            found = Some(value.ok_or("wrong locale protobuf wire type")?);
        }
    }
    Ok(found)
}
fn syntax(tag: &str) -> Result<(), String> {
    let mut subtags = tag.split('-');
    let first = subtags.next().ok_or("missing language")?;
    if !(2..=8).contains(&first.len())
        || !first.bytes().all(|b| b.is_ascii_alphabetic())
        || subtags
            .any(|s| s.is_empty() || s.len() > 8 || !s.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err("invalid framework locale tag".into());
    }
    Ok(())
}
fn language(tag: &str) -> Result<Language, String> {
    syntax(tag)?;
    match tag.split('-').next().unwrap_or("") {
        "en" => Ok(Language::English),
        "zh" => Ok(Language::Chinese),
        "ru" => Ok(Language::Russian),
        _ => Err("unsupported framework language".into()),
    }
}
fn configuration_fields(bytes: &[u8]) -> Result<Vec<ProtoField<'_>>, String> {
    if bytes.len() > MAXIMUM {
        return Err("framework locale output exceeds bound".into());
    }
    let outer = fields(bytes)?;
    let resources = fields(one(&outer, 1)?.ok_or("missing resources configuration")?)?;
    fields(one(&resources, 1)?.ok_or("missing framework configuration")?)
}

fn valid_region(region: &str) -> bool {
    (region.len() == 2 && region.bytes().all(|byte| byte.is_ascii_uppercase()))
        || (region.len() == 3 && region.bytes().all(|byte| byte.is_ascii_digit()))
}

fn single_stock_tag(bytes: &[u8]) -> Result<Option<String>, String> {
    let config = configuration_fields(bytes)?;
    let modern = one(&config, 20)?;
    let mut legacy = config.iter().filter(|(number, _)| *number == 4);
    let old = legacy.next();
    if legacy.next().is_some() || (old.is_some() && modern.is_some()) {
        return Ok(None);
    }
    let tag = if let Some(modern) = modern {
        std::str::from_utf8(modern)
            .map_err(|_| "invalid framework locale UTF-8")?
            .to_owned()
    } else if let Some((_, value)) = old {
        let locale = fields(value.ok_or("wrong locale wire type")?)?;
        if locale.iter().any(|(number, _)| !matches!(number, 1 | 2)) {
            return Ok(None);
        }
        let base = one(&locale, 1)?.ok_or("missing framework locale language")?;
        let base = std::str::from_utf8(base).map_err(|_| "invalid framework locale UTF-8")?;
        match one(&locale, 2)? {
            Some(country) if !country.is_empty() => {
                let country =
                    std::str::from_utf8(country).map_err(|_| "invalid framework country UTF-8")?;
                if !valid_region(country) {
                    return Ok(None);
                }
                format!("{base}-{country}")
            }
            _ => base.to_owned(),
        }
    } else {
        return Ok(None);
    };
    let (base, region) = tag.split_once('-').unwrap_or((&tag, ""));
    Ok((matches!(base, "en" | "zh") && (tag == base || valid_region(region))).then_some(tag))
}

/// AOSP 9: resources(1).configuration(1).locales(4).language(1).
/// AOSP 11: same wrapper, configuration.locale_list(20), comma-separated BCP47.
/// Order is significant: only the first framework locale selects the language.
pub fn parse(bytes: &[u8]) -> Result<Language, String> {
    let config = configuration_fields(bytes)?;
    let tags = one(&config, 20)?;
    let mut old = None;
    for (n, value) in &config {
        if *n == 4 {
            let locale = fields(value.ok_or("wrong locale wire type")?)?;
            let raw = one(&locale, 1)?.ok_or("missing locale language")?;
            let text = std::str::from_utf8(raw).map_err(|_| "invalid locale UTF-8")?;
            if old.is_none() {
                old = Some(language(text)?);
            } else {
                syntax(text)?;
            }
        }
    }
    let modern = if let Some(raw) = tags {
        let text = std::str::from_utf8(raw).map_err(|_| "invalid locale UTF-8")?;
        let mut entries = text.split(',');
        let primary = language(entries.next().ok_or("empty framework locale list")?)?;
        for secondary in entries {
            syntax(secondary)?;
        }
        Some(primary)
    } else {
        None
    };
    match (old, modern) {
        (Some(a), Some(b)) if a != b => Err("conflicting framework locale encodings".into()),
        (_, Some(b)) => Ok(b),
        (Some(a), None) => Ok(a),
        _ => Err("missing framework locale".into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn field(n: u8, b: &[u8]) -> Vec<u8> {
        let key = u16::from(n) << 3 | 2;
        let mut v = if key < 128 {
            vec![key as u8]
        } else {
            vec![(key as u8 & 127) | 128, (key >> 7) as u8]
        };
        v.push(b.len() as u8);
        v.extend(b);
        v
    }
    fn config(b: &[u8]) -> Vec<u8> {
        field(1, &field(1, b))
    }
    fn old(s: &str) -> Vec<u8> {
        field(4, &field(1, s.as_bytes()))
    }
    fn old_region(language: &str, country: &str) -> Vec<u8> {
        let mut locale = field(1, language.as_bytes());
        locale.extend(field(2, country.as_bytes()));
        config(&field(4, &locale))
    }

    #[test]
    fn stock_locale_requires_a_single_exact_framework_tag() {
        assert_eq!(
            single_stock_tag(&old_region("en", "US"))
                .unwrap()
                .as_deref(),
            Some("en-US")
        );
        assert_eq!(
            single_stock_tag(&config(&field(20, b"zh-CN")))
                .unwrap()
                .as_deref(),
            Some("zh-CN")
        );
        assert!(single_stock_tag(&old_region("ru", "RU")).unwrap().is_none());
        assert!(single_stock_tag(&config(&field(20, b"en-US,ru-RU")))
            .unwrap()
            .is_none());
        let mut ambiguous = old("en");
        ambiguous.extend(old("zh"));
        assert!(single_stock_tag(&config(&ambiguous)).unwrap().is_none());
        let mut legacy = field(1, b"en");
        legacy.extend(field(2, b"US"));
        legacy.extend(field(4, b"Latn"));
        assert!(single_stock_tag(&config(&field(4, &legacy)))
            .unwrap()
            .is_none());
    }

    #[test]
    fn native_confirmation_reports_why_the_proof_was_rejected() {
        let configuration = old_region("en", "US");
        let proof = read_stock_confirmation(
            || Ok(0),
            || Ok(configuration.clone()),
            |_| Ok("null".into()),
        );
        assert_eq!(proof, Err("persisted locale missing"));

        let proof = read_stock_confirmation(
            || Ok(0),
            || Ok(configuration.clone()),
            |_| Err("private provider details".into()),
        );
        assert_eq!(proof, Err("persisted locale query failed"));
    }

    #[test]
    fn native_confirmation_rejects_a_different_user_language_or_region() {
        let configuration = old_region("en", "US");
        let run = |users: [u32; 3], values: [&str; 2], configs: [&[u8]; 2]| {
            let mut users = users.into_iter();
            let mut values = values.into_iter();
            let mut configs = configs.into_iter();
            read_stock_confirmation(
                || Ok(users.next().unwrap()),
                || Ok(configs.next().unwrap().to_vec()),
                |_| Ok(values.next().unwrap().to_string()),
            )
        };
        let chinese = old_region("zh", "CN");
        assert_eq!(run([0; 3], ["en-US"; 2], [&configuration; 2]), Ok(()));
        assert_eq!(
            run([0, 1, 0], ["en-US"; 2], [&configuration; 2]),
            Err("current user changed during locale verification")
        );
        assert_eq!(
            run([0; 3], ["en-US", "en-GB"], [&configuration; 2]),
            Err("persisted and framework locales differ")
        );
        assert_eq!(
            run([0; 3], ["en-GB"; 2], [&configuration; 2]),
            Err("persisted and framework locales differ")
        );
        assert_eq!(
            run([0; 3], ["en-US", "zh-CN"], [&configuration, &chinese]),
            Err("framework locale changed during verification")
        );
    }

    #[test]
    fn android9() {
        assert_eq!(parse(&config(&old("ru"))).unwrap(), Language::Russian);
    }
    #[test]
    fn android11() {
        assert_eq!(
            parse(&config(&field(20, b"en-US,ru-RU"))).unwrap(),
            Language::English
        );
    }
    #[test]
    fn order() {
        let mut b = old("zh");
        b.extend(old("ru"));
        assert_eq!(parse(&config(&b)).unwrap(), Language::Chinese);
    }
    #[test]
    fn unknown_never_defaults() {
        assert!(parse(&config(&old("de"))).is_err());
    }
    #[test]
    fn duplicates() {
        let mut b = field(20, b"en");
        b.extend(field(20, b"en"));
        assert!(parse(&config(&b)).is_err());
    }
    #[test]
    fn conflicting() {
        let mut b = old("ru");
        b.extend(field(20, b"en"));
        assert!(parse(&config(&b)).is_err());
    }
    #[test]
    fn missing() {
        assert!(parse(&config(&[])).is_err());
    }
    #[test]
    fn truncation() {
        let b = config(&old("ru"));
        for n in 0..b.len() {
            assert!(parse(&b[..n]).is_err());
        }
    }
    #[test]
    fn malformed() {
        for b in [vec![0], vec![0x0b], vec![0xff; 11], vec![10, 255, 255, 255]] {
            assert!(parse(&b).is_err());
        }
    }
    #[test]
    fn invalid_tags() {
        for s in ["", "ru-", "en,,ru", "RU", "ru_RU"] {
            assert!(parse(&config(&field(20, s.as_bytes()))).is_err());
        }
    }
    #[test]
    fn field_order() {
        let mut b = field(20, b"ru-RU");
        b.extend([8, 1]);
        assert_eq!(parse(&config(&b)).unwrap(), Language::Russian);
    }
    #[test]
    fn bounded() {
        assert!(parse(&vec![0; MAXIMUM + 1]).is_err());
    }
    #[test]
    fn secondary_language_does_not_select_primary() {
        for tags in ["en-US,de-DE", "en-US,ru-RU", "en-US,fr-FR"] {
            assert_eq!(
                parse(&config(&field(20, tags.as_bytes()))).unwrap(),
                Language::English
            );
        }
        assert!(parse(&config(&field(20, b"de-DE,en-US"))).is_err());
        let mut old_pair = old("en");
        old_pair.extend(old("de"));
        assert_eq!(parse(&config(&old_pair)).unwrap(), Language::English);
        let mut conflict = old("en");
        conflict.extend(field(20, b"zh-CN,de-DE"));
        assert!(parse(&config(&conflict)).is_err());
    }
}
