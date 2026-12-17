use fedimint_gateway_common::LightningInfo;
use maud::{Markup, PreEscaped, html};

use crate::assets::GATEWAY_ICON_ROUTE;
use crate::error::{FieldErrors, UiError, diagnostics_entry_json};
use crate::format::format_msats_default;
use crate::icons;

pub(crate) fn gateway_brand_mark(size_class: &str) -> Markup {
    html! {
        div class=(format!("brand-mark {size_class}")) {
            img
                src=(GATEWAY_ICON_ROUTE)
                alt="Fedimint Lightning Gateway"
                class="brand-mark-img";
        }
    }
}

pub(crate) fn amount_span(msats: u64) -> Markup {
    html! {
        span class="num" data-msats=(msats) { (format_msats_default(msats)) }
    }
}

pub(crate) fn gateway_status_pill(state: &str) -> Markup {
    let (pill_class, dot_class) = match state {
        "Running" => ("pill pill--success", "dot dot--success"),
        "Syncing" | "Connected" | "ShuttingDown" => ("pill pill--warning", "dot dot--warning"),
        _ => ("pill pill--danger", "dot dot--danger"),
    };
    html! {
        span class=(pill_class) title=(format!("Gateway state: {state}")) {
            span class=(dot_class) {}
            (state)
        }
    }
}

pub(crate) fn lightning_sync_pill(gateway_state: &str, info: &LightningInfo) -> Markup {
    if gateway_state == "Syncing" {
        return html! {
            span class="pill pill--warning pill--secondary" {
                span class="dot dot--warning" {}
                "LN Syncing"
            }
        };
    }

    match info {
        LightningInfo::Connected {
            block_height,
            synced_to_chain,
            ..
        } => {
            if *synced_to_chain {
                html! {
                    span class="pill pill--info pill--secondary num" title="Lightning node synced to chain" {
                        span class="dot dot--success" {}
                        "#" (block_height)
                    }
                }
            } else {
                html! {
                    span class="pill pill--warning pill--secondary num" title="Lightning node syncing to chain" {
                        span class="dot dot--warning" {}
                        "Syncing #" (block_height)
                    }
                }
            }
        }
        LightningInfo::NotConnected => html! {
            span class="pill pill--danger pill--secondary" {
                span class="dot dot--danger" {}
                "LN Offline"
            }
        },
    }
}

pub(crate) fn error_card(err: &UiError) -> Markup {
    let diag_text = err.diagnostic_text();
    html! {
        div class="err-card" role="alert" data-diagnostic=(diagnostics_entry_json(err)) {
            div class="err-card-head" {
                div class="err-card-title" {
                    (icons::alert_triangle())
                    span { (err.title) }
                }
                button
                    type="button"
                    class="btn btn--sm"
                    data-copy=(diag_text)
                    data-copy-label="true"
                {
                    (icons::copy())
                    "Copy Diagnostic"
                }
            }
            div class="err-card-summary" { (err.summary) }
            @if let Some(hint) = &err.hint {
                div class="err-card-hint" {
                    strong { "What to check: " }
                    (hint)
                }
            }
            details class="err-tech" {
                summary { "Technical details" }
                pre {
                    (format!("Endpoint: {}\n\n{}", err.endpoint, err.technical_details))
                }
            }
        }
    }
}

pub(crate) fn banner(kind: &str, title: Option<&str>, message: &str) -> Markup {
    let icon = match kind {
        "success" => icons::check_circle(),
        "warning" | "danger" => icons::alert_triangle(),
        _ => icons::info(),
    };
    html! {
        div class=(format!("banner banner--{kind}")) role=(if kind == "danger" { "alert" } else { "status" }) {
            span class="banner-icon" { (icon) }
            div class="banner-body" {
                @if let Some(t) = title {
                    div class="banner-title" { (t) }
                }
                div { (message) }
            }
        }
    }
}

pub(crate) fn field_error(errors: &FieldErrors, field: &str) -> Markup {
    html! {
        @if let Some(msg) = errors.get(field) {
            div class="field-error" role="alert" {
                (msg)
            }
        }
    }
}

pub(crate) fn submit_button(label: &str, variant_class: &str) -> Markup {
    html! {
        button type="submit" class=(format!("btn {variant_class}")) {
            span class="btn-spinner" aria-hidden="true" {}
            span { (label) }
        }
    }
}

pub(crate) fn theme_toggle_button() -> Markup {
    html! {
        button
            type="button"
            class="btn btn--ghost btn--icon"
            data-theme-toggle="true"
            aria-label="Toggle color theme"
            title="Toggle color theme"
        {
            span data-icon-sun="true" hidden { (icons::sun()) }
            span data-icon-moon="true" { (icons::moon()) }
        }
    }
}

pub(crate) fn copyable_inline(full_value: &str, display_value: &str) -> Markup {
    html! {
        button
            type="button"
            class="btn btn--ghost btn--sm mono"
            data-copy=(full_value)
            data-copy-label="true"
            title=(format!("{full_value} (click to copy)"))
        {
            (display_value)
        }
    }
}

/// Inline head snippet executed before CSS paints to prevent theme flicker.
pub(crate) fn theme_init_script() -> Markup {
    html! {
        script {
            (PreEscaped(r#"(function(){try{var t=localStorage.getItem('fm-gw-theme');if(t!=='dark'&&t!=='light'){t=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';}document.documentElement.dataset.theme=t;}catch(_){}})();"#))
        }
    }
}
