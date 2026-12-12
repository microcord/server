//! Server discovery settings: the category list and the disallowed terms.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A discovery category as `GET /discovery/categories` returns it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryCategory {
    pub id: i64,
    pub name: String,
    /// Whether a guild can use it as its primary category.
    #[serde(default)]
    pub is_primary: bool,
    /// Names by locale (e.g. `{ "fr" = "Jeux" }`), used when a client asks with `locale`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub name_localizations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    /// The categories guilds can list themselves under. Discord doesn't publish its
    /// list, so the default is dcb's own; replacing it replaces the whole list.
    pub categories: Vec<DiscoveryCategory>,
    /// Terms that make a search term, keyword, guild name, description or channel
    /// name disallowed in discovery (matched case-insensitively anywhere in the text).
    pub banned_terms: Vec<String>,
    /// The category a guild gets until it picks one.
    pub default_primary_category_id: i64,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        const DEFAULT: &[(i64, &str, bool)] = &[
            (0, "General", true),
            (1, "Gaming", true),
            (2, "Music", true),
            (3, "Entertainment", true),
            (4, "Creative Arts", true),
            (5, "Science & Tech", true),
            (6, "Education", true),
            (7, "Sports", true),
            (8, "Fashion & Beauty", true),
            (9, "Relationships & Identity", true),
            (10, "Travel & Food", true),
            (11, "Fitness & Health", true),
            (12, "Finance", true),
            (13, "Other", true),
            (14, "General Chatting", true),
            (15, "Esports", false),
            (16, "Anime & Manga", false),
            (17, "Movies & TV", false),
            (18, "Books", false),
            (19, "Art", false),
            (20, "Writing", false),
            (21, "Crafts, DIY, & Making", false),
            (22, "Programming", false),
            (23, "Podcasts", false),
            (24, "Tabletop Games", false),
            (25, "Memes", false),
            (26, "News & Current Events", false),
            (27, "Cryptocurrency", false),
            (28, "Investing", false),
            (29, "Studying & Teaching", false),
            (30, "LFG", false),
            (31, "Theorycraft", false),
            (32, "Events", false),
            (33, "Fan Community", false),
            (34, "Language", false),
            (35, "Linux", false),
            (36, "Classical", false),
            (37, "Hip-Hop & Rap", false),
            (38, "Film Making", false),
            (39, "Graphic Design", false),
            (40, "Cooking", false),
            (41, "Photography", false),
            (42, "Roleplay", false),
            (43, "Emoji", false),
            (44, "Content Creator", false),
            (45, "Social", false),
            (46, "Lifestyle", false),
            (47, "Community", false),
            (48, "Clubs & Societies", false),
            (49, "Hobbies", true),
        ];
        Self {
            categories: DEFAULT
                .iter()
                .map(|(id, name, p)| DiscoveryCategory { id: *id, name: (*name).into(), is_primary: *p, name_localizations: BTreeMap::new() })
                .collect(),
            banned_terms: vec!["nsfw".into(), "porn".into(), "hentai".into()],
            default_primary_category_id: 0,
        }
    }
}

impl DiscoveryConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::HashSet::new();
        for c in &self.categories {
            if !seen.insert(c.id) {
                anyhow::bail!("discovery.categories: id {} is listed twice", c.id);
            }
            if c.name.trim().is_empty() {
                anyhow::bail!("discovery.categories: category {} has no name", c.id);
            }
        }
        if !self.categories.iter().any(|c| c.id == self.default_primary_category_id && c.is_primary) {
            anyhow::bail!("discovery.default_primary_category_id must be a primary category in discovery.categories");
        }
        if self.banned_terms.iter().any(|t| t.trim().is_empty()) {
            anyhow::bail!("discovery.banned_terms can't contain empty terms");
        }
        Ok(())
    }

    pub fn category(&self, id: i64) -> Option<&DiscoveryCategory> {
        self.categories.iter().find(|c| c.id == id)
    }

    /// The disallowed terms found in `text`.
    pub fn banned_in(&self, text: &str) -> Vec<String> {
        let lower = text.to_lowercase();
        self.banned_terms.iter().map(|t| t.to_lowercase()).filter(|t| lower.contains(t.as_str())).collect()
    }
}

#[cfg(test)]
mod tests {
    use figment::providers::{Format, Serialized, Toml};

    #[test]
    fn categories_from_toml() {
        let toml = r#"
[discovery]
default_primary_category_id = 1
banned_terms = ["Spam"]
categories = [
  { id = 1, name = "Gaming", is_primary = true, name_localizations = { fr = "Jeux" } },
  { id = 22, name = "Programming" },
]
"#;
        let cfg: crate::config::Config = figment::Figment::from(Serialized::defaults(crate::config::Config::default())).merge(Toml::string(toml)).extract().unwrap();
        cfg.validate().unwrap();
        let d = &cfg.discovery;
        assert_eq!(d.categories.len(), 2);
        assert!(!d.category(22).unwrap().is_primary);
        assert_eq!(d.category(1).unwrap().name_localizations["fr"], "Jeux");
        assert_eq!(d.banned_in("no SPAMMING"), vec!["spam".to_string()]);
    }

    #[test]
    fn defaults() {
        let d = super::DiscoveryConfig::default();
        assert_eq!((d.categories.len(), d.categories.iter().filter(|c| c.is_primary).count()), (50, 16));
        let mut bad = crate::config::Config::default();
        bad.discovery.default_primary_category_id = 22;
        assert!(bad.validate().is_err());
    }
}
