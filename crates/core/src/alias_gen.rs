use crate::util::{random_alphanumeric, random_uuid_v4};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasFormat {
    Uuid,
    RandomCharacters,
    RandomWords,
    RandomMaleName,
    RandomFemaleName,
    RandomNoun,
    Word,
    Custom,
}

impl AliasFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "uuid" => Some(Self::Uuid),
            "random_characters" => Some(Self::RandomCharacters),
            "random_words" => Some(Self::RandomWords),
            "random_male_name" => Some(Self::RandomMaleName),
            "random_female_name" => Some(Self::RandomFemaleName),
            "random_noun" => Some(Self::RandomNoun),
            "word" | "words" => Some(Self::Word),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

const ADJECTIVES: &[&str] = &[
    "quiet", "bright", "swift", "hidden", "lucky", "silver", "amber", "noble", "calm", "wild",
    "brave", "clever", "gentle", "rapid", "solid", "vivid", "warm", "cool", "green", "blue",
];
const NOUNS: &[&str] = &[
    "falcon", "river", "moon", "comet", "pine", "ember", "harbor", "meadow", "cloud", "sparrow",
    "otter", "fox", "oak", "stone", "wave", "star", "grove", "wind", "cedar", "finch",
];
const MALE_NAMES: &[&str] = &[
    "james", "liam", "noah", "oliver", "elijah", "lucas", "mason", "ethan", "logan", "jack",
    "henry", "leo", "sam", "ben", "max", "finn", "owen", "miles", "theo", "dean",
];
const FEMALE_NAMES: &[&str] = &[
    "emma", "olivia", "ava", "sophia", "mia", "amelia", "harper", "evelyn", "luna", "camila",
    "aria", "scarlett", "chloe", "ella", "grace", "hazel", "nova", "lily", "ivy", "zoe",
];

fn pick<'a>(items: &'a [&'a str]) -> &'a str {
    let b = crate::util::random_bytes(1)[0] as usize;
    items[b % items.len()]
}

pub fn generate_local_part(format: AliasFormat, custom: Option<&str>) -> Result<String, String> {
    let local = match format {
        AliasFormat::Custom => {
            let raw = custom.unwrap_or("").trim().to_ascii_lowercase();
            if !is_valid_local_part(&raw) {
                return Err("Invalid alias local part".to_string());
            }
            raw
        }
        AliasFormat::Uuid => random_uuid_v4(),
        AliasFormat::RandomCharacters => random_alphanumeric(10),
        AliasFormat::RandomWords => format!("{}-{}", pick(ADJECTIVES), pick(NOUNS)),
        AliasFormat::Word => format!("{}{}", pick(ADJECTIVES), pick(NOUNS)),
        AliasFormat::RandomMaleName => pick(MALE_NAMES).to_string(),
        AliasFormat::RandomFemaleName => pick(FEMALE_NAMES).to_string(),
        AliasFormat::RandomNoun => pick(NOUNS).to_string(),
    };
    Ok(local)
}

pub fn is_valid_local_part(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= 64
        && local.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_'
        })
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_local_parts() {
        assert!(is_valid_local_part("hello.world"));
        assert!(is_valid_local_part("a-b_c1"));
        assert!(!is_valid_local_part(""));
        assert!(!is_valid_local_part("Bad"));
        assert!(!is_valid_local_part("a+b"));
        assert!(!is_valid_local_part(".a"));
    }

    #[test]
    fn generates_formats() {
        assert_eq!(
            generate_local_part(AliasFormat::Custom, Some("hello")).unwrap(),
            "hello"
        );
        assert!(generate_local_part(AliasFormat::Custom, Some("bad@x")).is_err());
        assert_eq!(
            generate_local_part(AliasFormat::Uuid, None).unwrap().len(),
            36
        );
        assert_eq!(
            generate_local_part(AliasFormat::RandomCharacters, None)
                .unwrap()
                .len(),
            10
        );
        assert!(generate_local_part(AliasFormat::RandomWords, None)
            .unwrap()
            .contains('-'));
    }
}
