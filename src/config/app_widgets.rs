//! Application profile widget settings: the layouts widget configs can use, and limits.
//!
//! The shape of a layout definition (surface, key, display name, components with
//! fields and their allowed presentation types), the surface types, the layout keys and
//! the presentation types are documented. The components and fields inside each
//! Discord layout aren't, so the built-in ones are dcb's own and can be replaced here.

use serde::{Deserialize, Serialize};

/// Surfaces a widget config can fill.
pub const SURFACES: &[&str] = &["widget_top", "widget_bottom", "add_widget_preview", "mini_profile", "activity_accessory"];
/// How a field's value is shown.
pub const PRESENTATION_TYPES: &[&str] = &["image", "number", "text", "duration"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WidgetLayoutField {
    pub key: String,
    pub display_name: String,
    #[serde(default)]
    pub required: bool,
    pub allowed_presentation_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WidgetLayoutComponent {
    pub key: String,
    pub display_name: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub fields: Vec<WidgetLayoutField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WidgetLayoutDefinition {
    /// One of the documented layout definition keys, e.g. `widget_top_hero`.
    pub key: String,
    /// The surface it applies to, e.g. `widget_top`.
    pub surface: String,
    pub display_name: String,
    #[serde(default)]
    pub components: Vec<WidgetLayoutComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppWidgetsConfig {
    /// Layouts a widget config's surfaces can use (`GET /widget-configs/layout-definitions`).
    /// Replacing it replaces the whole list.
    pub layout_definitions: Vec<WidgetLayoutDefinition>,
    /// Most widget configs one application can have.
    pub max_configs_per_application: i64,
    /// Most game widgets on one profile (the documented one-per-type rule applies too).
    pub max_profile_widgets: usize,
    /// Longest comment on a game in a profile widget.
    pub max_game_comment_length: usize,
}

fn field(key: &str, name: &str, required: bool, types: &[&str]) -> WidgetLayoutField {
    WidgetLayoutField { key: key.into(), display_name: name.into(), required, allowed_presentation_types: types.iter().map(|t| (*t).into()).collect() }
}

fn component(key: &str, name: &str, required: bool, fields: Vec<WidgetLayoutField>) -> WidgetLayoutComponent {
    WidgetLayoutComponent { key: key.into(), display_name: name.into(), required, fields }
}

fn layout(key: &str, surface: &str, name: &str, components: Vec<WidgetLayoutComponent>) -> WidgetLayoutDefinition {
    WidgetLayoutDefinition { key: key.into(), surface: surface.into(), display_name: name.into(), components }
}

impl Default for AppWidgetsConfig {
    fn default() -> Self {
        const IMG: &[&str] = &["image"];
        const TXT: &[&str] = &["text"];
        const STAT: &[&str] = &["number", "text", "duration"];
        let hero = || vec![field("image", "Image", true, IMG), field("title", "Title", true, TXT), field("subtitle", "Subtitle", false, TXT)];
        let stats = || vec![field("label", "Label", true, TXT), field("value", "Value", true, STAT)];
        let one_stat = || vec![field("image", "Image", false, IMG), field("label", "Label", true, TXT), field("value", "Value", true, STAT)];
        let item = || vec![field("image", "Image", true, IMG), field("label", "Label", false, TXT)];
        let progress = || vec![field("label", "Label", true, TXT), field("current", "Current", true, &["number"]), field("goal", "Goal", true, &["number"])];
        let header = || component("header", "Header", true, hero());
        let stat = |required| component("stat", "Stat", required, one_stat());
        Self {
            layout_definitions: vec![
                layout("activity_accessory_stat", "activity_accessory", "Stat", vec![stat(true)]),
                layout("add_widget_preview_contained", "add_widget_preview", "Contained", vec![header()]),
                layout("add_widget_preview_hero", "add_widget_preview", "Hero", vec![header()]),
                layout("mini_profile_contained_stat", "mini_profile", "Contained Stat", vec![header(), stat(false)]),
                layout("mini_profile_hero_stat", "mini_profile", "Hero Stat", vec![header(), stat(false)]),
                layout(
                    "widget_bottom_collection",
                    "widget_bottom",
                    "Collection",
                    vec![component("item_1", "Item 1", true, item()), component("item_2", "Item 2", false, item()), component("item_3", "Item 3", false, item())],
                ),
                layout("widget_bottom_progress", "widget_bottom", "Progress", vec![component("progress", "Progress", true, progress())]),
                layout(
                    "widget_bottom_stats",
                    "widget_bottom",
                    "Stats",
                    vec![component("stat_1", "Stat 1", true, stats()), component("stat_2", "Stat 2", false, stats()), component("stat_3", "Stat 3", false, stats())],
                ),
                layout("widget_top_contained", "widget_top", "Contained", vec![header()]),
                layout("widget_top_hero", "widget_top", "Hero", vec![header()]),
            ],
            max_configs_per_application: 25,
            max_profile_widgets: 25,
            max_game_comment_length: 100,
        }
    }
}

impl AppWidgetsConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut keys = std::collections::HashSet::new();
        for l in &self.layout_definitions {
            if !keys.insert(l.key.as_str()) {
                anyhow::bail!("app_widgets.layout_definitions: {} is listed twice", l.key);
            }
            if !SURFACES.contains(&l.surface.as_str()) {
                anyhow::bail!("app_widgets.layout_definitions: {} has unknown surface {} (one of {SURFACES:?})", l.key, l.surface);
            }
            let mut comps = std::collections::HashSet::new();
            for c in &l.components {
                if !comps.insert(c.key.as_str()) {
                    anyhow::bail!("app_widgets.layout_definitions: {} has component {} twice", l.key, c.key);
                }
                let mut fields = std::collections::HashSet::new();
                for f in &c.fields {
                    if !fields.insert(f.key.as_str()) {
                        anyhow::bail!("app_widgets.layout_definitions: {}.{} has field {} twice", l.key, c.key, f.key);
                    }
                    if let Some(t) = f.allowed_presentation_types.iter().find(|t| !PRESENTATION_TYPES.contains(&t.as_str())) {
                        anyhow::bail!("app_widgets.layout_definitions: {}.{}.{} allows unknown presentation type {t} (one of {PRESENTATION_TYPES:?})", l.key, c.key, f.key);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn layout(&self, key: &str) -> Option<&WidgetLayoutDefinition> {
        self.layout_definitions.iter().find(|l| l.key == key)
    }
}

#[cfg(test)]
mod tests {
    use figment::providers::{Format, Serialized, Toml};

    #[test]
    fn layouts_from_toml() {
        let toml = r#"
[app_widgets]
max_configs_per_application = 3
[[app_widgets.layout_definitions]]
key = "widget_top_hero"
surface = "widget_top"
display_name = "Hero"
[[app_widgets.layout_definitions.components]]
key = "header"
display_name = "Header"
required = true
fields = [
  { key = "image", display_name = "Image", required = true, allowed_presentation_types = ["image"] },
  { key = "title", display_name = "Title", allowed_presentation_types = ["text"] },
]
"#;
        let cfg: crate::config::Config = figment::Figment::from(Serialized::defaults(crate::config::Config::default())).merge(Toml::string(toml)).extract().unwrap();
        cfg.validate().unwrap();
        let w = &cfg.app_widgets;
        assert_eq!((w.max_configs_per_application, w.max_profile_widgets, w.layout_definitions.len()), (3, 25, 1));
        let f = &w.layout("widget_top_hero").unwrap().components[0].fields[1];
        assert_eq!((f.key.as_str(), f.required), ("title", false));
    }

    #[test]
    fn bad_layouts_are_rejected() {
        let mut cfg = crate::config::Config::default();
        cfg.app_widgets.layout_definitions[0].surface = "nowhere".into();
        assert!(cfg.validate().is_err());
        let mut cfg = crate::config::Config::default();
        cfg.app_widgets.layout_definitions[0].components[0].fields[0].allowed_presentation_types = vec!["gif".into()];
        assert!(cfg.validate().is_err());
    }
}
