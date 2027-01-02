#![forbid(unsafe_code)]

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput, Fields, Lit, Meta, Token};
use syn::punctuated::Punctuated;

/// Derives compile-time Fabric telemetry & OpenTelemetry descriptor metadata
/// from `#[fabric(...)]` field attributes (pure Rust, zero YAML/CUE/CDDL).
///
/// Container attribute: `#[fabric_record(version = 1)]` (defaults to `1`).
/// Field attributes:
/// `#[fabric(scope = "host", name = "core.compute.cpu_free", unit = "cores", agg = "divisible_pool", role = "scoring_signal", polarity = "higher_better", window = "2s", freshness_ttl = "30s", source_class = "hardware_counter", delta = 0.05, exemplar = "host.id")]`
///
/// `name`, `polarity`, `window`, `freshness_ttl` and `source_class` are required: a consumer cannot rank, expire or trust a sample without them, so no value is assumed. Durations are whole `ms` or `s`; `window` lies between 500 ms and 10 s, and `freshness_ttl` is no shorter than `window`.
#[proc_macro_derive(FabricMetricRecord, attributes(fabric_record, fabric))]
pub fn derive_fabric_metric_record(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_metric_record(&input) {
        Ok(ts) => ts.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

/// Shortest and longest sampling window a metric may declare, in milliseconds.
const WINDOW_RANGE_MS: std::ops::RangeInclusive<u64> = 500..=10_000;

/// Parse a whole number of `ms` or `s` into milliseconds.
fn parse_duration_ms(lit: &syn::LitStr) -> syn::Result<u64> {
    let text = lit.value();
    let parsed = match (text.strip_suffix("ms"), text.strip_suffix('s')) {
        (Some(ms), _) => ms.parse::<u64>().ok(),
        (None, Some(secs)) => secs.parse::<u64>().ok().and_then(|secs| secs.checked_mul(1_000)),
        (None, None) => None,
    };
    parsed.ok_or_else(|| syn::Error::new_spanned(lit, "expected a duration such as \"500ms\" or \"10s\""))
}

fn required<T>(field: &syn::Field, key: &str, value: Option<T>) -> syn::Result<T> {
    value.ok_or_else(|| syn::Error::new_spanned(field, format!("missing `{key}` in #[fabric(...)]")))
}

fn expand_metric_record(input: &DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
    let struct_name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let mut schema_version: u32 = 1;
    for attr in &input.attrs {
        if attr.path().is_ident("fabric_record") {
            let nested = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
            for meta in nested {
                if let Meta::NameValue(nv) = meta {
                    if nv.path.is_ident("version") {
                        if let syn::Expr::Lit(expr_lit) = &nv.value {
                            if let Lit::Int(lit_int) = &expr_lit.lit {
                                schema_version = lit_int.base10_parse::<u32>()?;
                                continue;
                            }
                        }
                        return Err(syn::Error::new_spanned(&nv, "version must be an integer literal"));
                    }
                    return Err(syn::Error::new_spanned(&nv, "unsupported #[fabric_record] key"));
                }
            }
        }
    }

    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(named) => &named.named,
            _ => return Err(syn::Error::new_spanned(input, "FabricMetricRecord requires named struct fields")),
        },
        _ => return Err(syn::Error::new_spanned(input, "FabricMetricRecord supports structs only")),
    };

    let mut descriptor_tokens = Vec::new();

    for field in fields {
        let mut scope: Option<String> = None;
        let mut name: Option<String> = None;
        let mut unit: Option<String> = None;
        let mut agg: Option<String> = None;
        let mut role: Option<String> = None;
        let mut delta: Option<f64> = None;
        let mut exemplar: Option<String> = None;
        let mut polarity: Option<String> = None;
        let mut window_ms: Option<u64> = None;
        let mut freshness_ttl_ms: Option<u64> = None;
        let mut source_class: Option<String> = None;
        let mut has_attr = false;

        for attr in &field.attrs {
            if attr.path().is_ident("fabric") {
                has_attr = true;
                let nested = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
                for meta in nested {
                    let Meta::NameValue(nv) = meta else {
                        return Err(syn::Error::new_spanned(meta, "expected key = value in #[fabric(...)]"));
                    };
                    let key = nv.path.get_ident().map(ToString::to_string).unwrap_or_default();
                    let syn::Expr::Lit(expr_lit) = &nv.value else {
                        return Err(syn::Error::new_spanned(&nv.value, "expected literal value"));
                    };
                    match (key.as_str(), &expr_lit.lit) {
                        ("scope", Lit::Str(s)) => scope = Some(s.value()),
                        ("name", Lit::Str(s)) => name = Some(s.value()),
                        ("unit", Lit::Str(s)) => unit = Some(s.value()),
                        ("agg", Lit::Str(s)) => agg = Some(s.value()),
                        ("role", Lit::Str(s)) => role = Some(s.value()),
                        ("exemplar", Lit::Str(s)) => exemplar = Some(s.value()),
                        ("polarity", Lit::Str(s)) => polarity = Some(s.value()),
                        ("window", Lit::Str(s)) => window_ms = Some(parse_duration_ms(s)?),
                        ("freshness_ttl", Lit::Str(s)) => freshness_ttl_ms = Some(parse_duration_ms(s)?),
                        ("source_class", Lit::Str(s)) => source_class = Some(s.value()),
                        ("delta", Lit::Float(f)) => delta = Some(f.base10_parse::<f64>()?),
                        ("delta", Lit::Int(i)) => delta = Some(i.base10_parse::<f64>()?),
                        _ => return Err(syn::Error::new_spanned(&nv, "invalid or mismatched #[fabric(...)] attribute")),
                    }
                }
            }
        }

        if !has_attr {
            continue;
        }

        let metric_name = required(field, "name", name)?;
        if !(metric_name.starts_with("core.") || metric_name.starts_with("ext.")) {
            return Err(syn::Error::new_spanned(field, "metric `name` must start with `core.` or `ext.`"));
        }

        let scope_ident = match scope.as_deref().unwrap_or("host") {
            "host" => quote!(::fabric_schema::resources::ResourceScope::Host),
            "instance" => quote!(::fabric_schema::resources::ResourceScope::Instance),
            "edge" => quote!(::fabric_schema::resources::ResourceScope::Edge),
            "shared_domain" => quote!(::fabric_schema::resources::ResourceScope::SharedDomain),
            other => {
                return Err(syn::Error::new_spanned(
                    field,
                    format!("unknown scope `{other}`; expected host|instance|edge|shared_domain"),
                ))
            }
        };

        let agg_ident = match agg.as_deref().unwrap_or("divisible_pool") {
            "divisible_pool" => quote!(::fabric_schema::resources::AggregationSemantics::DivisiblePool),
            "exclusive_lock" => quote!(::fabric_schema::resources::AggregationSemantics::ExclusiveLock),
            "partitioned_slice" => quote!(::fabric_schema::resources::AggregationSemantics::PartitionedSlice),
            "shared_contended" => quote!(::fabric_schema::resources::AggregationSemantics::SharedContended),
            "non_schedulable_signal_only" => {
                quote!(::fabric_schema::resources::AggregationSemantics::NonSchedulableSignalOnly)
            }
            other => {
                return Err(syn::Error::new_spanned(
                    field,
                    format!("unknown agg `{other}`"),
                ))
            }
        };

        let role_ident = match role.as_deref().unwrap_or("scoring_signal") {
            "constraint_predicate" => quote!(::fabric_schema::resources::MetricRole::ConstraintPredicate),
            "headroom_derater" => quote!(::fabric_schema::resources::MetricRole::HeadroomDerater),
            "scoring_signal" => quote!(::fabric_schema::resources::MetricRole::ScoringSignal),
            "pressure_trigger" => quote!(::fabric_schema::resources::MetricRole::PressureTrigger),
            other => {
                return Err(syn::Error::new_spanned(
                    field,
                    format!("unknown role `{other}`"),
                ))
            }
        };

        let polarity_ident = match required(field, "polarity", polarity)?.as_str() {
            "higher_better" => quote!(::fabric_schema::resources::MetricPolarity::HigherBetter),
            "lower_better" => quote!(::fabric_schema::resources::MetricPolarity::LowerBetter),
            "threshold_bool" => quote!(::fabric_schema::resources::MetricPolarity::ThresholdBool),
            other => {
                return Err(syn::Error::new_spanned(
                    field,
                    format!("unknown polarity `{other}`; expected higher_better|lower_better|threshold_bool"),
                ))
            }
        };

        let source_class_ident = match required(field, "source_class", source_class)?.as_str() {
            "hardware_counter" => quote!(::fabric_schema::resources::SourceClass::HardwareCounter),
            "kernel_psi" => quote!(::fabric_schema::resources::SourceClass::KernelPsi),
            "active_flow" => quote!(::fabric_schema::resources::SourceClass::ActiveFlow),
            "peer_measured" => quote!(::fabric_schema::resources::SourceClass::PeerMeasured),
            "gateway_reported" => quote!(::fabric_schema::resources::SourceClass::GatewayReported),
            "operator_declared" => quote!(::fabric_schema::resources::SourceClass::OperatorDeclared),
            other => {
                return Err(syn::Error::new_spanned(
                    field,
                    format!("unknown source_class `{other}`; expected hardware_counter|kernel_psi|active_flow|peer_measured|gateway_reported|operator_declared"),
                ))
            }
        };

        let window_ms = required(field, "window", window_ms)?;
        if !WINDOW_RANGE_MS.contains(&window_ms) {
            return Err(syn::Error::new_spanned(field, "`window` must lie between 500ms and 10s"));
        }
        let freshness_ttl_ms = required(field, "freshness_ttl", freshness_ttl_ms)?;
        if freshness_ttl_ms < window_ms {
            return Err(syn::Error::new_spanned(field, "`freshness_ttl` must not be shorter than `window`"));
        }

        let unit_str = unit.unwrap_or_else(|| "1".to_string());
        let delta_val = delta.unwrap_or(0.0);
        let field_str = field
            .ident
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let exemplar_ts = match exemplar {
            Some(ex) => quote!(Some(#ex)),
            None => quote!(None),
        };

        descriptor_tokens.push(quote! {
            ::fabric_schema::otel::OtelMetricDescriptor {
                field_name: #field_str,
                metric_name: #metric_name,
                unit: #unit_str,
                scope: #scope_ident,
                aggregation: #agg_ident,
                role: #role_ident,
                polarity: #polarity_ident,
                window_ms: #window_ms,
                freshness_ttl_ms: #freshness_ttl_ms,
                source_class: #source_class_ident,
                delta_publish: #delta_val,
                exemplar_attribute: #exemplar_ts,
            }
        });
    }

    Ok(quote! {
        impl #impl_generics #struct_name #ty_generics #where_clause {
            /// Compile-time frozen schema version emitted by `fabric-schema-macros`.
            pub const SCHEMA_VERSION: u32 = #schema_version;

            /// Returns the schema version of this record.
            pub const fn schema_version() -> u32 {
                Self::SCHEMA_VERSION
            }

            /// Returns 1:1 OpenTelemetry metric and exemplar descriptors generated at compile time.
            pub const fn otel_descriptors() -> &'static [::fabric_schema::otel::OtelMetricDescriptor] {
                &[
                    #(#descriptor_tokens),*
                ]
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPLETE: [(&str, &str); 5] = [
        ("name", "core.test.metric"),
        ("polarity", "lower_better"),
        ("window", "500ms"),
        ("freshness_ttl", "30s"),
        ("source_class", "kernel_psi"),
    ];

    /// Expand a one-field record whose attributes are `COMPLETE` with `key` set to `value`, or left out for `None`.
    fn expand_with(key: &str, value: Option<&str>) -> Result<String, String> {
        let attributes = COMPLETE
            .iter()
            .filter_map(|(name, default)| {
                let chosen = if *name == key { value? } else { default };
                Some(format!("{name} = {chosen:?}"))
            })
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("struct Record {{ #[fabric({attributes})] field: u64 }}");
        let input = syn::parse_str::<DeriveInput>(&source).map_err(|err| err.to_string())?;
        expand_metric_record(&input)
            .map(|tokens| tokens.to_string().replace(' ', ""))
            .map_err(|err| err.to_string())
    }

    #[test]
    fn declared_attributes_reach_the_descriptor() {
        let tokens = expand_with("name", Some("core.test.metric")).unwrap();
        for expected in [
            "MetricPolarity::LowerBetter",
            "window_ms:500u64",
            "freshness_ttl_ms:30000u64",
            "SourceClass::KernelPsi",
        ] {
            assert!(tokens.contains(expected), "{expected} missing from {tokens}");
        }
    }

    #[test]
    fn every_required_attribute_is_a_compile_error_when_missing() {
        for (key, _) in COMPLETE {
            let error = expand_with(key, None).unwrap_err();
            assert_eq!(error, format!("missing `{key}` in #[fabric(...)]"));
        }
    }

    #[test]
    fn values_outside_the_schema_are_compile_errors() {
        for (key, value) in [
            ("polarity", "bigger_better"),
            ("source_class", "kernel_measured"),
            ("window", "499ms"),
            ("window", "11s"),
            ("window", "5"),
            ("window", "5m"),
            ("freshness_ttl", "499ms"),
            ("freshness_ttl", "1.5s"),
        ] {
            assert!(expand_with(key, Some(value)).is_err(), "{key} = {value} was accepted");
        }
        for (key, value) in [("window", "10s"), ("freshness_ttl", "500ms")] {
            assert!(expand_with(key, Some(value)).is_ok(), "{key} = {value} was refused");
        }
    }
}
