//! Localization loader for `app/locales/{en,ar}.json`, RTL layout helpers, and debug `en-XA`.
//!
//! Every user-visible string resolves through `nsh_core::t!` with zero key diffs between English
//! and Arabic.

use std::collections::HashMap;
use std::sync::OnceLock;

use nsh_core::i18n::Translations;
use nsh_core::platform::Locale;
use nsh_core::prelude::{LayoutDirection, SharedString, locale, set_locale};

/// Embedded built-in locale files (`tag`, `json`).
pub const LOCALES: &[(&str, &str)] = &[
    ("en", include_str!("../../../app/locales/en.json")),
    ("ar", include_str!("../../../app/locales/ar.json")),
];

/// Pseudo-locale tag available in debug and test builds to verify every visible string uses `t!`.
pub const PSEUDO: &str = "en-XA";

/// Supported user-selectable interface languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppLanguage {
    /// English (left-to-right).
    #[default]
    English,
    /// Arabic (right-to-left).
    Arabic,
}

impl AppLanguage {
    /// All selectable interface languages.
    pub const ALL: [Self; 2] = [Self::English, Self::Arabic];

    /// BCP-47 language tag.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Arabic => "ar",
        }
    }

    /// Native display label for this language.
    #[must_use]
    pub const fn native_label(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Arabic => "العربية",
        }
    }

    /// Layout reading direction for this language.
    #[must_use]
    pub const fn direction(self) -> LayoutDirection {
        match self {
            Self::English => LayoutDirection::Ltr,
            Self::Arabic => LayoutDirection::Rtl,
        }
    }

    /// Parses a BCP-47 language tag into an [`AppLanguage`].
    #[must_use]
    pub fn from_tag(tag: &str) -> Self {
        if tag.trim().to_ascii_lowercase().starts_with("ar") {
            Self::Arabic
        } else {
            Self::English
        }
    }
}

static TRANSLATIONS: OnceLock<Translations> = OnceLock::new();

/// Returns the app's startup translations containing English, Arabic, and debug/test `en-XA`.
#[must_use]
pub fn translations() -> Translations {
    TRANSLATIONS
        .get_or_init(|| {
            let include_pseudo = cfg!(debug_assertions)
                || cfg!(test)
                || std::env::var_os("ECCLESIAMAIL_PSEUDO_LOCALE").is_some();
            let mut map: HashMap<String, HashMap<String, String>> =
                HashMap::with_capacity(LOCALES.len() + usize::from(include_pseudo));
            for &(tag, raw) in LOCALES {
                match parse_locale(raw) {
                    Ok(entries) => {
                        if include_pseudo && tag == "en" {
                            let pseudo_entries = entries
                                .iter()
                                .map(|(k, v)| (k.clone(), pseudo(v)))
                                .collect();
                            map.insert(PSEUDO.to_owned(), pseudo_entries);
                        }
                        map.insert(tag.to_owned(), entries);
                    }
                    Err(err) => {
                        log::error!("failed to parse app/locales/{tag}.json: {err}");
                    }
                }
            }
            Translations::from_map(map)
        })
        .clone()
}

/// Switches the active NSH locale at runtime (`"en"` or `"ar"`) and updates `nsh-ui`'s
/// built-in accessibility and control labels to match.
pub fn apply_language(lang: AppLanguage) {
    if let Some(parsed) = Locale::parse(lang.tag()) {
        set_locale(Some(parsed));
    }
    sync_nsh_ui_translator(lang);
}

/// Synchronizes `nsh-ui`'s internal component labels (`Loading`, `Close`, `Back`, weekdays,
/// months) with EcclesiaMail's active [`AppLanguage`].
pub fn sync_nsh_ui_translator(lang: AppLanguage) {
    use nsh_ui::labels::Label;
    nsh_ui::set_translator(move |label| match (lang, label) {
        (AppLanguage::Arabic, Label::Loading) => Some(SharedString::from("جارٍ التحميل")),
        (AppLanguage::Arabic, Label::Close) => Some(SharedString::from("إغلاق")),
        (AppLanguage::Arabic, Label::Back) => Some(SharedString::from("رجوع")),
        (AppLanguage::Arabic, Label::Weekday0) => Some(SharedString::from("أح")),
        (AppLanguage::Arabic, Label::Weekday1) => Some(SharedString::from("إث")),
        (AppLanguage::Arabic, Label::Weekday2) => Some(SharedString::from("ثل")),
        (AppLanguage::Arabic, Label::Weekday3) => Some(SharedString::from("أر")),
        (AppLanguage::Arabic, Label::Weekday4) => Some(SharedString::from("خم")),
        (AppLanguage::Arabic, Label::Weekday5) => Some(SharedString::from("جم")),
        (AppLanguage::Arabic, Label::Weekday6) => Some(SharedString::from("سب")),
        _ => None,
    });
}

/// Returns the current reactive layout direction (`Rtl` for Arabic, `Ltr` otherwise).
#[must_use]
pub fn current_direction() -> LayoutDirection {
    let active = locale();
    if active.as_str().to_ascii_lowercase().starts_with("ar") {
        LayoutDirection::Rtl
    } else {
        LayoutDirection::Ltr
    }
}

fn parse_locale(json: &str) -> Result<HashMap<String, String>, serde_json::Error> {
    serde_json::from_str(json)
}

/// Converts English text to bracketed accented pseudo-text while preserving `%{name}` tokens.
#[must_use]
pub fn pseudo(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2 + 6);
    out.push('⟦');
    let mut rest = text;
    while let Some(start) = rest.find("%{") {
        out.extend(rest[..start].chars().map(accented));
        let end = rest[start..]
            .find('}')
            .map_or(rest.len(), |end| start + end + 1);
        out.push_str(&rest[start..end]);
        rest = &rest[end..];
    }
    out.extend(rest.chars().map(accented));
    out.push('⟧');
    out
}

fn accented(c: char) -> char {
    const LOWER: [char; 26] = [
        'å', 'ƀ', 'ç', 'đ', 'é', 'ƒ', 'ĝ', 'ĥ', 'î', 'ĵ', 'ķ', 'ļ', 'ɱ', 'ñ', 'ö', 'þ', 'ǫ', 'ŕ',
        'š', 'ţ', 'û', 'ṽ', 'ŵ', 'ẋ', 'ý', 'ž',
    ];
    const UPPER: [char; 26] = [
        'Å', 'ß', 'Ç', 'Đ', 'É', 'Ƒ', 'Ĝ', 'Ĥ', 'Î', 'Ĵ', 'Ķ', 'Ļ', 'Ṁ', 'Ñ', 'Ö', 'Þ', 'Ǫ', 'Ŕ',
        'Š', 'Ţ', 'Û', 'Ṽ', 'Ŵ', 'Ẋ', 'Ý', 'Ž',
    ];
    match c {
        'a'..='z' => LOWER.get((c as u8 - b'a') as usize).copied().unwrap_or(c),
        'A'..='Z' => UPPER.get((c as u8 - b'A') as usize).copied().unwrap_or(c),
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_files_match_disk_and_have_zero_key_diffs() {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../app/locales");
        let mut on_disk: Vec<String> = std::fs::read_dir(folder)
            .expect("app/locales readable")
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                name.strip_suffix(".json").map(str::to_owned)
            })
            .collect();
        on_disk.sort();
        let mut built_in: Vec<String> = LOCALES.iter().map(|(tag, _)| (*tag).to_owned()).collect();
        built_in.sort();
        assert_eq!(on_disk, built_in);

        let en = parse_locale(LOCALES[0].1).expect("en.json valid");
        for &(tag, raw) in &LOCALES[1..] {
            let other = parse_locale(raw).expect("locale valid");
            assert_eq!(en.len(), other.len(), "{tag} key count matches en");
            for (k, v) in &en {
                let ov = other.get(k).unwrap_or_else(|| panic!("{tag} missing {k}"));
                assert_eq!(placeholders(v), placeholders(ov), "{tag}:{k} args match");
            }
        }
    }

    #[test]
    fn pseudo_locale_preserves_placeholders() {
        assert_eq!(
            pseudo("%{count} trackers blocked"),
            "⟦%{count} ţŕåçķéŕš ƀļöçķéđ⟧"
        );
        assert!(translations().locales().iter().any(|t| t == PSEUDO));
    }

    fn placeholders(text: &str) -> Vec<&str> {
        let mut names: Vec<&str> = text
            .match_indices("%{")
            .filter_map(|(start, _)| {
                let end = text[start..].find('}')?;
                Some(&text[start + 2..start + end])
            })
            .collect();
        names.sort_unstable();
        names
    }
}
