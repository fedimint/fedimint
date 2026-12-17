use std::collections::BTreeMap;
use std::fmt::Display;

use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::{PeerId, TieredCounts};
use maud::{Markup, PreEscaped, html};

use crate::components::{amount_span, banner, error_card};
use crate::error::{UiError, render_qr_svg};
use crate::format::abbreviate_middle;
use crate::icons;

pub(crate) fn render_peers_tab(
    federation_id: FederationId,
    invite_codes: &BTreeMap<PeerId, (String, InviteCode)>,
) -> Markup {
    html! {
        section class="card" {
            div class="card-header" {
                h3 class="card-title" { "Federation Guardians & Invite Codes" }
                span class="pill num" { (format!("{} peer(s)", invite_codes.len())) }
            }

            @if invite_codes.is_empty() {
                div class="empty-state" {
                    div class="empty-icon" { (icons::server()) }
                    p class="empty-title" { "No peer invite codes available" }
                    p class="empty-desc" { "Invite codes will appear once guardian metadata is synced." }
                }
            } @else {
                div class="table-wrap" {
                    table class="data-table" {
                        thead {
                            tr {
                                th { "Peer ID" }
                                th { "Guardian Name" }
                                th { "Invite Code" }
                                th style="text-align: right;" { "Actions" }
                            }
                        }
                        tbody {
                            @for (peer_id, (name, code)) in invite_codes {
                                @let code_str = code.to_string();
                                @let tpl_id = format!("tpl-peer-qr-{federation_id}-{peer_id}");
                                tr {
                                    td class="mono num" { (peer_id) }
                                    td { strong { (name) } }
                                    td class="mono" style="font-size: 0.78rem;" {
                                        (abbreviate_middle(&code_str, 14, 10))
                                    }
                                    td style="text-align: right;" {
                                        div class="row-gap" style="justify-content: flex-end;" {
                                            button
                                                type="button"
                                                class="btn btn--sm"
                                                data-copy=(code_str)
                                                data-copy-label="true"
                                            {
                                                (icons::copy())
                                                "Copy"
                                            }
                                            button
                                                type="button"
                                                class="btn btn--sm"
                                                data-open-drawer-template=(tpl_id)
                                                data-drawer-title=(format!("Invite Code — Peer {peer_id} ({name})"))
                                            {
                                                (icons::qr())
                                                "QR"
                                            }
                                        }

                                        template id=(tpl_id) {
                                            div class="stack" {
                                                @match render_qr_svg(&code_str) {
                                                    Ok(svg_html) => {
                                                        div class="qr-frame qr-frame--lg" {
                                                            (PreEscaped(svg_html))
                                                        }
                                                    }
                                                    Err(err) => {
                                                        (banner(
                                                            "warning",
                                                            Some("QR code unavailable"),
                                                            &format!("Copy the invite code text below ({err})."),
                                                        ))
                                                    }
                                                }
                                                div class="code-block" { (code_str) }
                                                div class="row-between" {
                                                    button type="button" class="btn" data-drawer-close="true" { "Close" }
                                                    button
                                                        type="button"
                                                        class="btn btn--accent"
                                                        data-copy=(code_str)
                                                        data-copy-label="true"
                                                    {
                                                        (icons::copy())
                                                        "Copy Invite Code"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn render_notes_tab<E: Display>(
    note_summary: &Result<TieredCounts, E>,
    oob: bool,
) -> Markup {
    html! {
        section id="fed-notes-card" class="card" hx-swap-oob=[oob.then_some("true")] {
            div class="card-header" {
                h3 class="card-title" { "Ecash Note Denominations" }
            }

            @match note_summary {
                Ok(notes) if notes.is_empty() => {
                    div class="empty-state" {
                        div class="empty-icon" { (icons::layers()) }
                        p class="empty-title" { "No ecash notes in wallet" }
                        p class="empty-desc" {
                            "Peg in Bitcoin on-chain or receive ecash to populate denominations for this federation."
                        }
                    }
                }
                Ok(notes) => {
                    @let total_msats = notes.total_amount().msats.max(1) as f64;
                    div class="table-wrap" {
                        table class="data-table" {
                            thead {
                                tr {
                                    th { "Denomination" }
                                    th { "Count" }
                                    th { "Share" }
                                    th style="text-align: right;" { "Subtotal" }
                                }
                            }
                            tbody {
                                @for (denomination, count) in notes.iter() {
                                    @let subtotal = denomination * (count as u64);
                                    @let share_pct = ((subtotal.msats as f64 / total_msats) * 100.0).min(100.0);
                                    tr {
                                        td { (amount_span(denomination.msats)) }
                                        td class="num" { (count) }
                                        td {
                                            div class="denom-bar-track" title=(format!("{share_pct:.1}% of balance")) {
                                                div class="denom-bar-fill" style=(format!("width: {share_pct:.1}%;")) {}
                                            }
                                        }
                                        td style="text-align: right;" { (amount_span(subtotal.msats)) }
                                    }
                                }
                            }
                            tfoot {
                                tr style="font-weight: 700; background: var(--bg-surface-subtle);" {
                                    td { "Total" }
                                    td class="num" { (notes.count_items()) }
                                    td {}
                                    td style="text-align: right;" { (amount_span(notes.total_amount().msats)) }
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    div class="card-body" {
                        @let ui_err = UiError::from_gateway_error(
                            "Could not load ecash note summary",
                            "/note_summary",
                            err,
                        );
                        (error_card(&ui_err))
                    }
                }
            }
        }
    }
}
