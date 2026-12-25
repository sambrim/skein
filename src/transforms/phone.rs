//! Phone-number lookup (keyless, offline).
//!
//! Resolves a phone number against the public numbering plan (ITU/E.164 via
//! libphonenumber metadata): validity, the country it belongs to, its calling
//! code, the line type (mobile / fixed / VoIP / …), and canonical formats. This
//! is the "public phonebook registry" part — it describes the *number*, not its
//! owner. Reverse name/address lookup requires paid data-broker APIs and is
//! deliberately not wired in.

use async_trait::async_trait;
use phonenumber::Mode;

use crate::model::{Entity, EntityKind};
use crate::transforms::{Ctx, Output, Transform};

pub struct PhoneInfo;

#[async_trait]
impl Transform for PhoneInfo {
    fn id(&self) -> &'static str {
        "phone_info"
    }
    fn name(&self) -> &'static str {
        "Phone number lookup"
    }
    fn description(&self) -> &'static str {
        "Resolve the number in the public numbering plan: country, calling code, line type, and formats."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Phone)
    }

    async fn run(&self, input: &Entity, _ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let raw = input.value.trim();

        let parsed = match phonenumber::parse(None, raw) {
            Ok(n) => n,
            Err(_) => {
                out.note("Could not parse — enter the number in international format, e.g. +14155552671.");
                return Ok(out);
            }
        };

        let valid = phonenumber::is_valid(&parsed);
        out.set_source_prop("valid", serde_json::json!(valid));
        out.set_source_prop("country_code", serde_json::json!(format!("+{}", parsed.country().code())));
        if let Some(id) = parsed.country().id() {
            out.set_source_prop("country", serde_json::json!(format!("{id:?}")));
        }
        let ty = parsed.number_type(&phonenumber::metadata::DATABASE);
        out.set_source_prop("line_type", serde_json::json!(pretty_type(ty)));
        out.set_source_prop("e164", serde_json::json!(parsed.format().mode(Mode::E164).to_string()));
        out.set_source_prop("international", serde_json::json!(parsed.format().mode(Mode::International).to_string()));
        out.set_source_prop("national", serde_json::json!(parsed.format().mode(Mode::National).to_string()));

        if valid {
            out.note(
                "Metadata from the public numbering plan. Reverse name/address lookup needs a paid \
                 data-broker API and is intentionally not included.",
            );
        } else {
            out.note("Number parsed but is not valid for its region — treat the details with caution.");
        }
        Ok(out)
    }
}

fn pretty_type(t: phonenumber::Type) -> &'static str {
    use phonenumber::Type::*;
    match t {
        FixedLine => "Fixed line",
        Mobile => "Mobile",
        FixedLineOrMobile => "Fixed line or mobile",
        TollFree => "Toll-free",
        PremiumRate => "Premium rate",
        SharedCost => "Shared cost",
        Voip => "VoIP",
        PersonalNumber => "Personal number",
        Pager => "Pager",
        Uan => "UAN",
        Emergency => "Emergency",
        Voicemail => "Voicemail",
        ShortCode => "Short code",
        StandardRate => "Standard rate",
        Carrier => "Carrier-specific",
        NoInternational => "No international dialling",
        Unknown => "Unknown",
    }
}
