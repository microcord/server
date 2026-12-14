//! Commerce and promotion routes (store, billing, entitlements, quests, collectibles,
//! referrals, guild analytics, safety hub, family center). This server sells nothing
//! and has no ads, so lists come back empty, lookups find nothing and purchases are
//! refused, which is what the official clients show as "nothing here yet".
//! Generated from the Userdoccers route list; edit with care.

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::{no_content, Auth};
use crate::error::{ApiError, ApiResult};
use crate::state::State;

/// Refuses anything that would spend money or grant a paid item.
pub async fn unavailable() -> Response {
    ApiError::coded(StatusCode::BAD_REQUEST, 0, "Purchases are not available on this server").into_response()
}

fn not_found(code: u32, msg: &'static str) -> Response {
    ApiError::coded(StatusCode::NOT_FOUND, code, msg).into_response()
}

/// Guild analytics need VIEW_GUILD_INSIGHTS; this server keeps no analytics, so the series are empty.
async fn analytics(AxState(state): AxState<State>, Auth(me): Auth, Path(params): Path<Vec<(String, String)>>) -> ApiResult<Json<Value>> {
    let gid = params.iter().find(|(k, _)| k == "guild_id").map(|(_, v)| v.clone()).unwrap_or_default();
    let (_, ctx) = super::guilds::guild_access(&state, &gid, me.id).await?;
    if !ctx.has(crate::permissions::VIEW_GUILD_INSIGHTS) {
        return Err(ApiError::missing_permissions());
    }
    Ok(Json(json!([])))
}

async fn location(AxState(state): AxState<State>, Auth(_me): Auth) -> Json<Value> {
    Json(json!({"country_code": state.cfg.instance.country_code, "subdivision_code": null}))
}

fn safety_unavailable() -> Response {
    ApiError::coded(StatusCode::BAD_REQUEST, 0, "Account appeals are not available on this server").into_response()
}

/// Discord's own Nitro and server boost plans, by the SKU they belong to: (plan id,
/// name, interval, interval count). The official clients look these up by id while
/// drawing the Nitro and boost settings pages and stop with "Plan not found" when one
/// is missing, so the plans are listed even though nothing can be bought here.
const PREMIUM_PLANS: &[(&str, &[(&str, &str, u8, u8)])] = &[
    // Nitro Basic
    ("978380684370378762", &[("978380692553465866", "Nitro Basic Monthly", 1, 1), ("1024422698568122368", "Nitro Basic Yearly", 2, 1)]),
    // Nitro Classic
    ("521846918637420545", &[("511651871736201216", "Nitro Classic Monthly", 1, 1), ("511651876987469824", "Nitro Classic Yearly", 2, 1)]),
    // Nitro
    (
        "521847234246082599",
        &[
            ("511651880837840896", "Nitro Monthly", 1, 1),
            ("511651885459963904", "Nitro Yearly", 2, 1),
            ("642251038925127690", "Nitro 3 Month", 1, 3),
            ("944037208325619722", "Nitro 6 Month", 1, 6),
            ("1432523012455792640", "Nitro Squad Monthly", 1, 1),
        ],
    ),
    // Legacy Nitro
    ("521842865731534868", &[("511651856145973248", "Nitro Monthly (Legacy)", 1, 1), ("511651860671627264", "Nitro Yearly (Legacy)", 2, 1)]),
    // Server boost
    (
        "590663762298667008",
        &[
            ("590665532894740483", "Server Boost Monthly", 1, 1),
            ("590665538238152709", "Server Boost Yearly", 2, 1),
            ("944037355453415424", "Server Boost 3 Month", 1, 3),
            ("944037391444738048", "Server Boost 6 Month", 1, 6),
        ],
    ),
];

/// The plans of one SKU as `subscription-plans` returns them. Prices are zero in every
/// purchase type (default, gift, sale, upgrade and mobile ones), since no plan is sold.
fn sku_plans(sku: &str) -> Vec<Value> {
    let Some((_, plans)) = PREMIUM_PLANS.iter().find(|(s, _)| *s == sku) else { return Vec::new() };
    let price = json!({
        "country_prices": {"country_code": "US", "prices": [{"currency": "usd", "amount": 0, "exponent": 2}]},
        "payment_source_prices": {},
    });
    let prices: serde_json::Map<String, Value> = (0..=8).map(|t: u8| (t.to_string(), price.clone())).collect();
    plans
        .iter()
        .map(|(id, name, interval, count)| {
            json!({
                "id": id,
                "name": name,
                "sku_id": sku,
                "interval": interval,
                "interval_count": count,
                "tax_inclusive": true,
                "currency": "usd",
                "price": 0,
                "price_tier": null,
                "prices": prices,
            })
        })
        .collect()
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/billing/popup-bridge/{type}", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/billing/popup-bridge/{type}/callback", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/billing/popup-bridge/{type}/callback/{state}/{response_type}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/billing/adyen/payment-methods", get(|Auth(_me): Auth| async move { Json(json!({"payment_methods": []})) }))
        .route("/users/@me/billing/checkout-recovery", get(|Auth(_me): Auth| async move { Json(json!({"is_eligible": false})) }))
        .route("/users/@me/billing/churn-user-offer", post(|Auth(_me): Auth| async move { unavailable().await }).get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/billing/eligible-application-subscription-guilds", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/users/@me/billing/location-info", get(location))
        .route("/users/@me/billing/nitro-affinity", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/users/@me/billing/payment-source-creation-context", get(|Auth(_me): Auth| async move { Json(json!({"store_country": null, "allowed_payment_source_types": [], "allowed_billing_address_countries": []})) }))
        .route("/users/@me/billing/payment-sources/validate-billing-address", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/payment-sources/{payment_source_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }).patch(|Auth(_me): Auth| async move { unavailable().await }).delete(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/billing/paypal/billing-agreement-tokens", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/stripe/setup-intents", post(|Auth(_me): Auth| async move { unavailable().await }))
        // The client asks here which Nitro trial or discount it may offer; there is none.
        .route("/users/@me/billing/user-offer", post(|Auth(_me): Auth| async move { Json(json!({"user_trial_offer": null, "user_discount_offer": null, "available_nudge": null, "should_trigger_offer": false, "offer_created": false})) }))
        // The Shop's timed collection offers: one window that ended long ago, with nothing in it.
        .route("/collectibles-collection-sequenced-offers", get(|Auth(_me): Auth| async move { Json(json!({"collection_id": "0", "starts_at": "2015-05-13T00:00:00+00:00", "ends_at": "2015-05-13T00:00:00+00:00", "promotions": [], "help_center_article_id": null})) }))
        .route("/users/@me/billing/user-offer/redeem", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/billing/verify-purchase-request", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/store/email/resend-payment-verification", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/invoice/breakdown", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/billing/payments", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/users/@me/billing/payments/{payment_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/billing/payments/{payment_id}/void", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/subscriptions/preview", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/subscriptions/{subscription_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }).patch(|Auth(_me): Auth| async move { unavailable().await }).delete(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/subscriptions/{subscription_id}/invoices", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/users/@me/billing/subscriptions/{subscription_id}/invoices/{subscription_invoice_id}/pay", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/subscriptions/{subscription_id}/preview", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }).patch(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/billing/subscriptions/{subscription_id}/promotion-reward", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/guilds/premium/subscription-slots/{premium_guild_subscription_slot_id}/cancel", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/guilds/premium/subscription-slots/{premium_guild_subscription_slot_id}/uncancel", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/guilds/premium/subscriptions", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/users/@me/guilds/premium/subscriptions/cooldown", get(|Auth(_me): Auth| async move { Json(json!({"ends_at": null, "limit": 0, "remaining": 0})) }))
        .route("/applications/storefront/interactions/premium-button/{store_listing_id}", get(|Auth(_me): Auth| async move { not_found(10028, "Unknown Store Listing") }))
        .route("/applications/{application_id}/store-layout", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/applications/{application_id}/storefront/publish", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/partner-sdk/application/{application_id}/skus", get(|Auth(_me): Auth| async move { Json(json!([])) }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/partner-sdk/applications/{application_id}/storefront", get(|Auth(_me): Auth| async move { Json(json!([])) }).put(|Auth(_me): Auth| async move { unavailable().await }).delete(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/partner-sdk/applications/{application_id}/storefront/skus/{sku_id}", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }))
        .route("/partner-sdk/applications/{application_id}/storefront/skus/{sku_id}/eligibility", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/partner-sdk/guilds/{guild_id}/application-storefront", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/partner-sdk/guilds/{guild_id}/application-storefront/announcement", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/partner-sdk/storefront-config", get(|Auth(_me): Auth| async move { Json(json!({})) }))
        .route("/partner-sdk/storefront-eligibility", get(|Auth(_me): Auth| async move { Json(json!({"eligible": false})) }))
        .route("/store/applications/{application_id}/assets", get(|Auth(_me): Auth| async move { Json(json!([])) }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/store/applications/{application_id}/assets/{asset_id}", delete(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/store/consumable/pricing/{sku_id}", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }))
        .route("/store/eulas/{eula_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/store/listings", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/store/listings/{store_listing_id}", get(|Auth(_me): Auth| async move { not_found(10028, "Unknown Store Listing") }).patch(|Auth(_me): Auth| async move { unavailable().await }).delete(|Auth(_me): Auth| async move { not_found(10028, "Unknown Store Listing") }))
        .route("/store/price-tiers", get(||  async move { Json(json!([])) }))
        .route("/store/price-tiers/{price_tier}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/store/published-listings/applications", get(||  async move { Json(json!([])) }))
        .route("/store/published-listings/applications/{application_id}", get(|Auth(_me): Auth| async move { not_found(10028, "Unknown Store Listing") }))
        .route("/store/published-listings/skus", get(||  async move { Json(json!([])) }))
        .route("/store/published-listings/skus/subscription-plans", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/store/published-listings/skus/{sku_id}", get(|Auth(_me): Auth| async move { not_found(10028, "Unknown Store Listing") }))
        .route("/store/published-listings/skus/{sku_id}/subscription-plans", get(|Auth(_me): Auth, Path(sku): Path<String>| async move { Json(Value::Array(sku_plans(&sku))) }))
        // Discord's API docs: a SKU's subscriptions. No SKU exists here.
        .route("/skus/{sku_id}/subscriptions", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }))
        .route("/skus/{sku_id}/subscriptions/{subscription_id}", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }))
        .route("/store/skus/{sku_id}/listings", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/store/skus/{sku_id}/plans", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/store/skus/{sku_id}/purchase", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/storefront/collections/{collection_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/storefront/products/sku/{sku_id}", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }))
        .route("/storefront/products/skus", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/storefront/products/{product_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/storefront/skus/prices", get(|Auth(_me): Auth| async move { Json(json!({})) }))
        .route("/subscription-plans/{subscription_plan_id}/subscription-group-listing", get(|Auth(_me): Auth| async move { not_found(10028, "Unknown Store Listing") }))
        .route("/users/@me/consumable/confetti", get(|Auth(_me): Auth| async move { Json(json!([])) }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/consumable/hd-streaming", get(|Auth(_me): Auth| async move { Json(json!([])) }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/virtual-currency/balance", get(|Auth(_me): Auth| async move { Json(json!({"balance": 0})) }))
        .route("/virtual-currency/skus/{sku_id}/redeem", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/applications/{application_id}/gift-code-batches", get(|Auth(_me): Auth| async move { Json(json!([])) }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/applications/{application_id}/gift-code-batches/{gift_code_batch_id}", get(|Auth(_me): Auth| async move { not_found(10038, "Unknown Gift Code") }))
        .route("/entitlements/gift-codes/{code}", get(|Auth(_me): Auth| async move { not_found(10038, "Unknown Gift Code") }))
        .route("/entitlements/gift-codes/{code}/redeem", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/entitlements/gift-codes", get(|Auth(_me): Auth| async move { Json(json!([])) }).post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/entitlements/gift-codes/{code}", delete(|Auth(_me): Auth| async move { not_found(10038, "Unknown Gift Code") }))
        .route("/quests/@me", get(|Auth(_me): Auth| async move { Json(json!({"quests": [], "excluded_quests": [], "quest_enrollment_blocked_until": null})) }))
        .route("/quests/@me/claimed", get(|Auth(_me): Auth| async move { Json(json!({"quests": []})) }))
        .route("/quests/creatives/{ad_creative_id}/claim-reward", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/decision", get(|Auth(_me): Auth| async move { Json(json!({"request_id": "", "quest": null, "creative": null, "ad_identifiers": null, "ad_context": null})) }))
        .route("/quests/earned-decision", get(|Auth(_me): Auth| async move { Json(json!({"request_id": "", "quest": null, "creative": null, "ad_identifiers": null, "ad_context": null})) }))
        .route("/quests/get-decisions", get(|Auth(_me): Auth| async move { Json(json!({"decisions": []})) }))
        .route("/quests/preview", get(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/reset-recent-quest-completions", delete(|Auth(_me): Auth| async move { no_content() }))
        .route("/quests/{quest_id}", get(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/claim-reward", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/console/start", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/console/stop", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/dismissible-content/{quest_content_type}/dismiss", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/enroll", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/heartbeat", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/preview", get(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/preview/complete", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/preview/dismissibility", delete(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/preview/status", delete(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/reward-code", get(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/quests/{quest_id}/video-progress", post(|Auth(_me): Auth| async move { not_found(10000, "Unknown Quest") }))
        .route("/bogo-promotions", get(|Auth(_me): Auth| async move { Json(json!({"promotions": []})) }))
        .route("/outbound-promotions/{promotion_id}/claim", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/outbound-promotions/codes", get(|Auth(_me): Auth| async move { Json(json!([])) }))
        .route("/referrals/{referral_id}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/referrals/eligibility", get(|Auth(_me): Auth| async move { Json(json!({"referrals_remaining": 0, "sent_user_ids": [], "refresh_at": null, "has_eligible_friends": false, "recipient_status": {}})) }))
        .route("/users/@me/referrals/eligible-users", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/referrals/incentive-eligibility", get(|Auth(_me): Auth| async move { Json(json!({"is_eligible_for_incentive": false})) }))
        .route("/users/@me/referrals/{user_id}", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/collectibles-categories/v2", get(|Auth(_me): Auth| async move { Json(json!({"categories": []})) }))
        .route("/collectibles-products/{sku_id}", get(|Auth(_me): Auth| async move { not_found(10027, "Unknown SKU") }))
        .route("/collectibles-shop", get(|Auth(_me): Auth| async move { Json(json!({"categories": [], "shop_blocks": []})) }))
        .route("/collectibles-shop-tab-layouts/{collectibles_shop_tab}", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/shop/search", get(|Auth(_me): Auth| async move { Json(json!({"results": [], "total_results": 0})) }))
        .route("/users/@me/claim-premium-collectibles-product", put(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/claim-reward-category-product", put(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/users/@me/collectibles-marketing", get(|Auth(_me): Auth| async move { Json(json!({"marketings": {}})) }))
        .route("/users/@me/valid-collectibles-gift-recipient", get(|Auth(_me): Auth| async move { Json(json!({"valid": false})) }))
        .route("/users/@me/valid-collectibles-gift-recipients-batch", get(|Auth(_me): Auth| async move { Json(json!({})) }))
        .route("/guilds/{guild_id}/analytics/audience/new-members-by-discord-tenure", get(analytics))
        .route("/guilds/{guild_id}/analytics/audience/participators-by-guild-tenure", get(analytics))
        .route("/guilds/{guild_id}/analytics/audience/participators-by-platform", get(analytics))
        .route("/guilds/{guild_id}/analytics/audience/participators-by-reg-country", get(analytics))
        .route("/guilds/{guild_id}/analytics/channel-following/announcements-by-channel", get(analytics))
        .route("/guilds/{guild_id}/analytics/channel-following/following-guild-size-by-channel", get(analytics))
        .route("/guilds/{guild_id}/analytics/channel-following/overview", get(analytics))
        .route("/guilds/{guild_id}/analytics/channel-following/reach", get(analytics))
        .route("/guilds/{guild_id}/analytics/engagement/base", get(analytics))
        .route("/guilds/{guild_id}/analytics/engagement/muters", get(analytics))
        .route("/guilds/{guild_id}/analytics/engagement/overview", get(analytics))
        .route("/guilds/{guild_id}/analytics/engagement/pruneable-members", get(analytics))
        .route("/guilds/{guild_id}/analytics/engagement/text-channels", get(analytics))
        .route("/guilds/{guild_id}/analytics/engagement/voice-channels", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/activation", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/joins", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/joins-by-invite-link", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/joins-by-referrer", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/joins-by-source", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/leavers", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/membership", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/overview", get(analytics))
        .route("/guilds/{guild_id}/analytics/growth-activation/retention", get(analytics))
        .route("/guilds/{guild_id}/analytics/welcome-screen/funnel", get(analytics))
        .route("/checkpoint", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/checkpoint/loot", post(|Auth(_me): Auth| async move { unavailable().await }))
        .route("/apex/experiments", get(|Auth(_me): Auth| async move { Json(json!({"assignments": []})) }))
        .route("/apex/experiments/metadata", get(|Auth(_me): Auth| async move { Json(json!({"experiments": []})) }))
        .route("/safety-hub/@me", get(|Auth(_me): Auth| async move { Json(json!({"classifications": [], "guild_classifications": [], "account_standing": {"state": 100}, "is_dsa_eligible": false, "is_appeal_eligible": false, "appeal_eligibility": []})) }))
        .route("/safety-hub/request-review/{classification_id}", put(|Auth(_me): Auth| async move { safety_unavailable() }))
        .route("/safety-hub/suspended/@me", post(|Auth(_me): Auth| async move { safety_unavailable() }))
        .route("/safety-hub/suspended/check-verification", post(|Auth(_me): Auth| async move { safety_unavailable() }))
        .route("/safety-hub/suspended/request-review/{classification_id}", put(|Auth(_me): Auth| async move { safety_unavailable() }))
        .route("/safety-hub/suspended/request-verification", post(|Auth(_me): Auth| async move { safety_unavailable() }))
        .route("/family-center/@me", get(|Auth(_me): Auth| async move { Json(json!({"linked_users": [], "teen_audit_log": null, "users": []})) }))
        .route("/family-center/@me/link-code", get(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/users/@me/linked-users", get(|Auth(_me): Auth| async move { Json(json!({"linked_users": [], "users": []})) }).post(|Auth(_me): Auth| async move { unavailable().await }).patch(|Auth(_me): Auth| async move { unavailable().await }).delete(|Auth(_me): Auth| async move { not_found(0, "404: Not Found") }))
        .route("/downloads/distributions/app/installers/latest", get(||  async move { not_found(0, "404: Not Found") }))
        .route("/updates/distributions/app/manifests/latest", get(|| async move { no_content() }))
}
