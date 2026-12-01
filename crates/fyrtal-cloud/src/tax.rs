//! Value added tax on invoices, from the point of view of one seller in one
//! EU member state.
//!
//! What is sold is a service delivered electronically. Which tax applies
//! follows from where the buyer is and whether the buyer is a business with a
//! VAT number the EU's own register (VIES) confirms:
//!
//! - **in the seller's country:** the seller's rate;
//! - **a business elsewhere in the EU, number confirmed:** no tax on the
//!   invoice; the buyer accounts for it (reverse charge);
//! - **anyone else in the EU:** the seller's rate. That is right for
//!   consumers only while such sales stay under the EU-wide threshold of
//!   10,000 euros a year; above it each sale is taxed at the buyer's
//!   country's rate through the one-stop shop, which is not built;
//! - **outside the EU:** no tax of the seller's country.
//!
//! This is the rule as its authors understand it, not advice. An accountant
//! in the seller's country has to confirm it before an invoice is relied on.

/// The member states, by the two letters the rest of the world uses. Greece
/// is `GR` here and `EL` in VAT numbers; see [`vat_prefix`].
pub const EU: [&str; 27] = [
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI",
    "ES", "SE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The buyer is in the seller's country.
    Domestic,
    /// A business in another member state with a confirmed VAT number.
    ReverseCharge,
    /// In another member state without a confirmed VAT number.
    EuWithoutNumber,
    OutsideEu,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Domestic => "domestic",
            Kind::ReverseCharge => "reverse_charge",
            Kind::EuWithoutNumber => "eu_without_number",
            Kind::OutsideEu => "outside_eu",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Treatment {
    pub kind: Kind,
    /// In percent; 0 when the seller charges none.
    pub rate: f64,
    /// What the invoice has to say about it.
    pub note: String,
}

/// The tax on a sale by a seller in `seller` (whose standard rate is `rate`)
/// to a buyer in `buyer`. `confirmed` is whether the buyer's VAT number was
/// confirmed by VIES.
pub fn treatment(seller: &str, rate: f64, buyer: &str, confirmed: bool) -> Treatment {
    let percent = format!("{}%", rate);
    if buyer == seller {
        return Treatment { kind: Kind::Domestic, rate, note: format!("VAT {percent}.") };
    }
    if !EU.contains(&buyer) {
        return Treatment {
            kind: Kind::OutsideEu,
            rate: 0.0,
            note: "No VAT is charged: the service is supplied to a recipient outside the European Union, where the place of supply is.".to_string(),
        };
    }
    if confirmed {
        return Treatment {
            kind: Kind::ReverseCharge,
            rate: 0.0,
            note: "Reverse charge: VAT is to be accounted for by the recipient (Article 196 of Council Directive 2006/112/EC).".to_string(),
        };
    }
    Treatment {
        kind: Kind::EuWithoutNumber,
        rate,
        note: format!("VAT {percent} of the supplier's country is charged: no valid VAT number of another member state was given."),
    }
}

/// The tax on an amount, in cents, rounded to the nearest cent with halves up.
pub fn vat_cents(base_cents: i64, rate: f64) -> i64 {
    if base_cents <= 0 || !rate.is_finite() || rate <= 0.0 {
        return 0;
    }
    let rate_bps = (rate * 100.0).round() as i128;
    ((base_cents as i128 * rate_bps + 5_000) / 10_000) as i64
}

/// The letters a country's VAT numbers start with: the country's own, except Greece's `EL`.
pub fn vat_prefix(country: &str) -> &str {
    if country == "GR" {
        "EL"
    } else {
        country
    }
}

/// A VAT number as VIES wants it: without its country letters, spaces, dots or
/// dashes. `None` if what is left is not the letters and digits of a number.
pub fn vat_number(country: &str, text: &str) -> Option<String> {
    let cleaned: String = text.chars().filter(|c| !matches!(c, ' ' | '.' | '-' | '\t')).collect::<String>().to_ascii_uppercase();
    let number = cleaned.strip_prefix(vat_prefix(country)).unwrap_or(&cleaned);
    let shaped = (2..=12).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'*');
    shaped.then(|| number.to_string())
}

/// Officially assigned ISO 3166-1 alpha-2 country codes (sorted).
const COUNTRIES: [&str; 249] = [
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
];

/// Whether the text is an ISO 3166-1 alpha-2 country code.
pub fn is_country(text: &str) -> bool {
    COUNTRIES.binary_search(&text).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buyers_place_and_number_decide_the_tax() {
        let bulgaria = |buyer: &str, confirmed: bool| treatment("BG", 20.0, buyer, confirmed);
        // At home the rate applies, with a number or without.
        assert_eq!((bulgaria("BG", false).kind, bulgaria("BG", false).rate), (Kind::Domestic, 20.0));
        assert_eq!(bulgaria("BG", true).kind, Kind::Domestic);
        // A confirmed business elsewhere in the EU accounts for the tax itself.
        let germany = bulgaria("DE", true);
        assert_eq!((germany.kind, germany.rate), (Kind::ReverseCharge, 0.0));
        assert!(germany.note.contains("Reverse charge") && germany.note.contains("Article 196"));
        // Without a confirmed number the seller's rate is charged.
        assert_eq!((bulgaria("DE", false).kind, bulgaria("DE", false).rate), (Kind::EuWithoutNumber, 20.0));
        // Outside the EU nothing is charged, whatever number is claimed.
        for country in ["US", "GB", "CH", "NO", "UA"] {
            assert_eq!((bulgaria(country, true).kind, bulgaria(country, false).rate), (Kind::OutsideEu, 0.0), "{country}");
        }
        assert_eq!(bulgaria("GR", true).kind, Kind::ReverseCharge, "Greece is a member under GR");
    }

    #[test]
    fn tax_is_rounded_to_the_cent() {
        assert_eq!(vat_cents(315, 20.0), 63);
        assert_eq!(vat_cents(1000, 20.0), 200);
        assert_eq!(vat_cents(1, 20.0), 0);
        assert_eq!(vat_cents(3, 20.0), 1, "0.6 of a cent is a cent");
        assert_eq!(vat_cents(999, 0.0), 0);
        assert_eq!(vat_cents(12345, 9.0), 1111);
    }

    #[test]
    fn vat_numbers_are_cleaned_and_checked_for_shape() {
        assert_eq!(vat_number("DE", "DE 123 456 789").as_deref(), Some("123456789"));
        assert_eq!(vat_number("DE", "123456789").as_deref(), Some("123456789"));
        assert_eq!(vat_number("IE", "ie6388047v").as_deref(), Some("6388047V"));
        assert_eq!(vat_number("GR", "EL-123456789").as_deref(), Some("123456789"), "Greek numbers start with EL");
        assert_eq!(vat_number("NL", "NL.0012.34567.B01").as_deref(), Some("001234567B01"));
        for bad in ["", "DE", "DE1", "DE1234567890123", "DE12345678!", "DE 123/456"] {
            assert_eq!(vat_number("DE", bad), None, "{bad:?}");
        }
        assert!(is_country("BG") && !is_country("bg") && !is_country("BGR") && !is_country("B1"));
        assert_eq!(EU.len(), 27);
    }
}
