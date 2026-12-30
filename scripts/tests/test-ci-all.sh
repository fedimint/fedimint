#!/usr/bin/env bash

set -euo pipefail

source scripts/_common.sh

# prevent locale settings messing with some setups
export LANG=C

if [ "$(ulimit -Sn)" -lt "10000" ]; then
  >&2 echo "⚠️  ulimit too small. Running 'ulimit -Sn 10000' to avoid problems running tests"
  ulimit -Sn 10000
fi

>&2 echo "Iroh DHT & Iroh next-stack are disabled during tests"
export FM_IROH_ENABLE_DHT=false
export FM_IROH_ENABLE_NEXT=false
export FM_IROH_DHT_ENABLE=false
export FM_IROH_RELAYS_ENABLE=false
export FM_IROH_N0_DISCOVERY_ENABLE=false
export FM_IROH_PKARR_RESOLVER_ENABLE=false
export FM_IROH_PKARR_PUBLISHER_ENABLE=false

export RUST_LOG="fm::test=debug,info,${RUST_LOG:-}"

# https://stackoverflow.com/a/72183258/134409
# this hangs in CI (no tty?)
# yes 'will cite' | parallel --citation 2>/dev/null 1>/dev/null || true
if [ -n "${HOME:-}" ] && [ -d "$HOME" ]; then
  mkdir -p "$HOME/.parallel"
  touch "$HOME/.parallel/will-cite"
fi

# Avoid re-building workspace in parallel in all test derivations
# Note: Respect 'CARGO_PROFILE' that crane uses
>&2 echo "Pre-building workspace..."
build_workspace
# Avoid re-building tests in parallel in all test derivations
>&2 echo "Pre-building tests..."
build_workspace_tests

# We've just built everything there is to built, so we should not have a
# need to be build things again from now on, but since cargo does not
# let us enforce it, we need to go behind its back. We put a fake 'rustc'
# in the PATH.
# If you really need to break this rule, ping dpc
export CARGO_DENY_COMPILATION=1

function rust_unit_tests() {
  # unit tests don't use binaries from old versions, so there's no need to run for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" cargo nextest run ${CARGO_PROFILE:+--cargo-profile ${CARGO_PROFILE}} ${CARGO_PROFILE:+--profile ${CARGO_PROFILE}} --workspace --all-targets
  fi
}
export -f rust_unit_tests

function recoverytool_tests() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/recoverytool-tests.sh
}
export -f recoverytool_tests

function reconnect_test() {
  # reconnect-test runs a degraded federation, so we need to override FM_OFFLINE_NODES
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/reconnect-test.sh
}
export -f reconnect_test

function ln_reconnect_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/lightning-reconnect-test.sh
}
export -f ln_reconnect_test

function gw_reboot_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/gateway-reboot-test.sh
}
export -f gw_reboot_test

function gw_config_test_lnd() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/gateway-module-test.sh config-test lnd
}
export -f gw_config_test_lnd

function gw_refused_payment_refund_test() {
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_DISABLE_BASE_FEES=1 ./scripts/tests/gateway-module-test.sh refused-payment-refund-test
  fi
}
export -f gw_refused_payment_refund_test

function gw_restore_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/gateway-module-test.sh backup-restore-test
}
export -f gw_restore_test

function gw_liquidity_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/gateway-module-test.sh liquidity-test
}
export -f gw_liquidity_test

function gw_liquidity_test_walletv2() {
  # walletv2 is not supported by older versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    # Keep walletv2 peg-in diagnostics visible for CI flake investigation:
    # https://github.com/fedimint/fedimint/pull/8702
    fm-run-test "${FUNCNAME[0]}" env \
      RUST_LOG="fm::devimint=debug,fm::client::module::walletv2=debug,fm::module::walletv2=debug,${RUST_LOG:-}" \
      FM_ENABLE_MODULE_WALLETV2=true \
      FM_ENABLE_MODULE_WALLET=false \
      ./scripts/tests/gateway-module-test.sh liquidity-test
  fi
}
export -f gw_liquidity_test_walletv2

function gw_liquidity_test_mintv2() {
  # mintv2 is not supported by older versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_ENABLE_MODULE_MINTV2=true FM_ENABLE_MODULE_MINT=false ./scripts/tests/gateway-module-test.sh liquidity-test
  fi
}
export -f gw_liquidity_test_mintv2

function gw_esplora_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/gateway-module-test.sh esplora-test
}
export -f gw_esplora_test

function latency_reissue() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/latency-test.sh reissue
}
export -f latency_reissue

function latency_ln_send() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/latency-test.sh ln-send
}
export -f latency_ln_send

function latency_ln_receive() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/latency-test.sh ln-receive
}
export -f latency_ln_receive

function latency_fm_pay() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/latency-test.sh fm-pay
}
export -f latency_fm_pay

function latency_restore() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/latency-test.sh restore
}
export -f latency_restore

function meta_module() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/meta-module-test.sh
}
export -f meta_module

function lnv2_module_gateway_registration() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh gateway-registration
}
export -f lnv2_module_gateway_registration

function lnv2_module_payments() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh payments
}
export -f lnv2_module_payments

function lnv2_module_duplicate_payment() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh duplicate-payment
}
export -f lnv2_module_duplicate_payment

function lnv2_module_federation_outage() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh federation-outage
}
export -f lnv2_module_federation_outage

function lnv2_mintv2_walletv2_lightning_payments() {
  # v2 modules are not supported by older versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=1 FM_ENABLE_MODULE_MINTV2=true FM_ENABLE_MODULE_MINT=false FM_ENABLE_MODULE_WALLETV2=true FM_ENABLE_MODULE_WALLET=false ./scripts/tests/lnv2-module-test.sh payments
  fi
}
export -f lnv2_mintv2_walletv2_lightning_payments

function lnv2_mintv2_walletv2_accounts() {
  # v2 modules are not supported by older versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=1 FM_ENABLE_MODULE_MINTV2=true FM_ENABLE_MODULE_MINT=false FM_ENABLE_MODULE_WALLETV2=true FM_ENABLE_MODULE_WALLET=false ./scripts/tests/lnv2-module-test.sh accounts
  fi
}
export -f lnv2_mintv2_walletv2_accounts

function lnv2_module_lnurl_pay() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh lnurl-pay
}
export -f lnv2_module_lnurl_pay

function lnv2_module_lnurl_recovery() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh lnurl-recovery
}
export -f lnv2_module_lnurl_recovery

function lnv2_module_direct_htlc() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv2-module-test.sh direct-htlc
}
export -f lnv2_module_direct_htlc

function gatewayv2_gateway_registration() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh gateway-registration
  fi
}
export -f gatewayv2_gateway_registration

function gatewayv2_payments() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh payments
  fi
}
export -f gatewayv2_payments

function gatewayv2_lnurl_pay() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh lnurl-pay
  fi
}
export -f gatewayv2_lnurl_pay

function gatewayv2_invoice_paid_twice() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh invoice-paid-twice
  fi
}
export -f gatewayv2_invoice_paid_twice

function gatewayv2_send_of_registered_hash() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh send-of-registered-hash
  fi
}
export -f gatewayv2_send_of_registered_hash

function gatewayv2_two_clients_pay_one_invoice() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh two-clients-pay-one-invoice
  fi
}
export -f gatewayv2_two_clients_pay_one_invoice

function gatewayv2_restart_with_send_in_flight() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh restart-with-send-in-flight
  fi
}
export -f gatewayv2_restart_with_send_in_flight

function gatewayv2_remove_federation_with_send_in_flight() {
  # gatewaydv2 needs the v2 module set, which older versions do not support, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh remove-federation-with-send-in-flight
  fi
}
export -f gatewayv2_remove_federation_with_send_in_flight

# Deliberately absent from the test list below: this scenario turns on the client
# holding the ecash afterwards, which the devimint harness does not observe when
# mintv2 is the mint module, which gatewayv2-test.sh has to force because
# gatewaydv2 speaks no other mint. See the comment at the end of
# `test_lnurl_pay` in modules/fedimint-lnv2-tests/bin/gatewayv2-tests.rs. Kept
# here so restoring the coverage is a matter of putting the name back.
function gatewayv2_lnurl_recovery() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/gatewayv2-test.sh lnurl-recovery
}
export -f gatewayv2_lnurl_recovery

function lnv1_lnv2_swap() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/lnv1-lnv2-swap-test.sh
}
export -f lnv1_lnv2_swap

function walletv2_module() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/walletv2-module-test.sh
}
export -f walletv2_module

function mintv2_module_test() {
  # mintv2 tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/mintv2-module-test.sh
  fi
}
export -f mintv2_module_test

function mint_client_sanity() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/mint-client-sanity.sh
}
export -f mint_client_sanity

function mint_client_restore() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/mint-client-restore.sh
}
export -f mint_client_restore

function guardian_backup() {
  # guardian-backup-test runs a degraded federation, so we need to override FM_OFFLINE_NODES
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/guardian-backup.sh
}
export -f guardian_backup

function cannot_replay_tx() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/cannot-replay-tx.sh
}
export -f cannot_replay_tx

function test_offline_client_initialization() {
  # test runs with all servers offline, so we need to override FM_OFFLINE_NODES
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/test-offline-client-initialization.sh
}
export -f test_offline_client_initialization

function test_client_config_change_detection() {
  # test modifies server configs and restarts, so we need to override FM_OFFLINE_NODES
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/test-client-config-change-detection.sh
}
export -f test_client_config_change_detection

function test_admin_auth() {
  # test requires v0.11.0-alpha features, skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" ./scripts/tests/test-admin-auth.sh
  fi
}
export -f test_admin_auth

function circular_deposit() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/circular-deposit-test.sh
}
export -f circular_deposit

function wallet_recovery() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/wallet-recovery-test.sh
}
export -f wallet_recovery

function wallet_recovery_2() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/wallet-recovery-test-2.sh
}
export -f wallet_recovery_2

function mint_recovery_v1() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/mint-recovery-test.sh
}
export -f mint_recovery_v1

function mint_recovery_v2() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/mint-recovery-test-v2.sh
}
export -f mint_recovery_v2

function devimint_cli_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/devimint-cli-test.sh
}
export -f devimint_cli_test

function devimint_cli_test_single() {
  fm-run-test "${FUNCNAME[0]}" env FM_OFFLINE_NODES=0 ./scripts/tests/devimint-cli-test-single.sh
}
export -f devimint_cli_test_single

function guardian_metadata_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/guardian-metadata-test.sh
}
export -f guardian_metadata_test

function load_test_tool_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/load-test-tool-test.sh
}
export -f load_test_tool_test

function bckn_bitcoind_dummy() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind FM_BITCOIND_TEST_ONLY=dummy ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_dummy

function bckn_bitcoind_mint() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind FM_BITCOIND_TEST_ONLY=mint ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_mint

function bckn_bitcoind_wallet() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}_group_1" env \
      FM_TEST_ONLY=bitcoind \
      FM_BITCOIND_TEST_ONLY=wallet \
      FM_WALLET_TEST_GROUP=1 \
      ./scripts/tests/backend-test.sh
    fm-run-test "${FUNCNAME[0]}_group_2" env \
      FM_TEST_ONLY=bitcoind \
      FM_BITCOIND_TEST_ONLY=wallet \
      FM_WALLET_TEST_GROUP=2 \
      ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_wallet

function bckn_bitcoind_ln() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind FM_BITCOIND_TEST_ONLY=ln ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_ln

function bckn_bitcoind_lnv2() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind FM_BITCOIND_TEST_ONLY=lnv2 ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_lnv2

function bckn_bitcoind_walletv2() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind FM_BITCOIND_TEST_ONLY=walletv2 ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_walletv2

function bckn_bitcoind_mintv2() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind FM_BITCOIND_TEST_ONLY=mintv2 ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_bitcoind_mintv2

function bckn_gw_client() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind-ln-gateway FM_BITCOIND_GW_TEST_ONLY=gateway-client ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_gw_client

function bckn_gw_not_client() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" env FM_TEST_ONLY=bitcoind-ln-gateway FM_BITCOIND_GW_TEST_ONLY=not-gateway-client ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_gw_not_client

function bckn_esplora() {
  # backend tests don't support different versions, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}_group_1" env \
      FM_TEST_ONLY=esplora \
      FM_WALLET_TEST_GROUP=1 \
      ./scripts/tests/backend-test.sh
    fm-run-test "${FUNCNAME[0]}_group_2" env \
      FM_TEST_ONLY=esplora \
      FM_WALLET_TEST_GROUP=2 \
      ./scripts/tests/backend-test.sh
  fi
}
export -f bckn_esplora

function wasm_test() {
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    # TODO: move this check to when forming the test list
    if which wasm-pack 1>/dev/null 2>/dev/null ; then
      fm-run-test "${FUNCNAME[0]}" ./scripts/tests/wasm-test.sh
    else
      echo >&2 "### SKIP: ${FUNCNAME[0]}"
    fi
  fi
}
export -f wasm_test

function recurringd_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/recurringd-test.sh
}
export -f recurringd_test

function always_success_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/always-success-test.sh
}
export -f always_success_test

function large_setup_test() {
  fm-run-test "${FUNCNAME[0]}" ./scripts/tests/large-setup-test.sh
}
export -f large_setup_test

function devimint_exec_failure_test() {
  # only devimint's own code is under test, so we skip for backwards-compatibility tests
  if [ -z "${FM_BACKWARDS_COMPATIBILITY_TEST:-}" ]; then
    fm-run-test "${FUNCNAME[0]}" ./scripts/tests/devimint-exec-failure-test.sh
  fi
}
export -f devimint_exec_failure_test

# allows versions to be passed in as either a single string or multiple params
# e.g. `"v0.3.0 v0.4.0"` is the same as `v0.3.0 v0.4.0`
if [ "$#" -eq 1 ]; then
  IFS=' ' read -r -a tagged_versions <<< "$1"
else
  tagged_versions=("$@")
fi
num_versions="$#"
versions=( "${tagged_versions[@]}" "current" )
if [[ "$num_versions" == "0" ]]; then
  mapfile -t version_matrix < <(generate_current_only_matrix "${versions[@]}")
else
  # precompile binaries
  binaries=( "fedimintd" "fedimint-cli" "gateway-cli" "gatewayd" )
  for version in "${versions[@]}" ; do
    if [ "$version" == "current" ] ; then
      continue
    fi
    for binary in "${binaries[@]}" ; do
      # for dkg we need to use the fedimint-cli version that matches fedimintd
      if [ "$binary" == "fedimintd" ]; then
        var_name=$(nix_binary_version_var_name "fedimint-cli" "$version")
        binary_path=$(nix_build_binary_for_version "fedimint-cli" "$version")
        export "${var_name}=${binary_path}"
      fi
      var_name=$(nix_binary_version_var_name "$binary" "$version")
      binary_path=$(nix_build_binary_for_version "$binary" "$version")
      export "${var_name}=${binary_path}"
    done
  done

  if [ -n "${FM_FULL_VERSION_MATRIX:-}" ]; then
    mapfile -t version_matrix < <(generate_full_matrix "${versions[@]}")
  else
    mapfile -t version_matrix < <(generate_partial_matrix "${versions[@]}")
  fi
fi

tests_to_run_in_parallel=()
for _ in $(seq "${FM_TEST_CI_ALL_TIMES:-1}"); do
# NOTE: try to keep the slowest tests first, except 'always_success_test',
# as it's used for failure test
tests_to_run_in_parallel+=(
  "always_success_test"
  "rust_unit_tests"
  # TODO: unfortunately it seems like something about headless firefox is broken when
  # running in xarg -P or gnu parallel. Try re-enabling in the future and see if it works.
  # Other than this problem, everything about it is working.
  # "wasm_test"
  "bckn_bitcoind_dummy"
  "bckn_bitcoind_mint"
  "bckn_bitcoind_wallet"
  "bckn_bitcoind_ln"
  "bckn_bitcoind_lnv2"
  "bckn_bitcoind_walletv2"
  "bckn_bitcoind_mintv2"
  "bckn_gw_client"
  "bckn_gw_not_client"
  "bckn_esplora"
  "latency_reissue"
  "latency_ln_send"
  "latency_ln_receive"
  "latency_fm_pay"
  "latency_restore"
  "reconnect_test"
  "ln_reconnect_test"
  "gw_reboot_test"
  "gw_config_test_lnd"
  "gw_refused_payment_refund_test"
  "gw_restore_test"
  "gw_liquidity_test"
  "gw_liquidity_test_walletv2"
  "gw_liquidity_test_mintv2"
  "lnv2_module_gateway_registration"
  "lnv2_module_payments"
  "lnv2_module_duplicate_payment"
  "lnv2_module_federation_outage"
  "lnv2_mintv2_walletv2_lightning_payments"
  "lnv2_mintv2_walletv2_accounts"
  "lnv2_module_lnurl_pay"
  "lnv2_module_lnurl_recovery"
  "lnv2_module_direct_htlc"
  "gatewayv2_gateway_registration"
  "gatewayv2_payments"
  "gatewayv2_lnurl_pay"
  "gatewayv2_invoice_paid_twice"
  "gatewayv2_send_of_registered_hash"
  "gatewayv2_two_clients_pay_one_invoice"
  "gatewayv2_restart_with_send_in_flight"
  "gatewayv2_remove_federation_with_send_in_flight"
  "lnv1_lnv2_swap"
  "walletv2_module"
  "mintv2_module_test"
  "devimint_cli_test"
  "devimint_cli_test_single"
  "guardian_metadata_test"
  "load_test_tool_test"
  "recoverytool_tests"
  "guardian_backup"
  "meta_module"
  "mint_client_sanity"
  "mint_client_restore"
  "cannot_replay_tx"
  "test_offline_client_initialization"
  "test_client_config_change_detection"
  "test_admin_auth"
  "circular_deposit"
  "wallet_recovery"
  "wallet_recovery_2"
  "mint_recovery_v1"
  "mint_recovery_v2"
  "recurringd_test"
  "devimint_exec_failure_test"
  "large_setup_test"
)
done

tests_with_versions=()
for version_combo in "${version_matrix[@]}"; do

  # read the versions from the format "FM: $fed_version CLI: $client_version GW: $gateway_version"
  IFS=' ' read -r -a tokens <<< "$version_combo"
  fed_version="${tokens[1]}"
  client_version="${tokens[3]}"
  gateway_version="${tokens[5]}"

  if are_all_versions_current "$fed_version" "$client_version" "$gateway_version"; then
    lnv2_flags=("LNv2: 1")
  elif supports_lnv2 "$fed_version" "$client_version" "$gateway_version"; then
    lnv2_flags=("LNv2: 0" "LNv2: 1")
  else
    lnv2_flags=("LNv2: 0")
  fi

  for test in "${tests_to_run_in_parallel[@]}"; do
    for lnv2 in "${lnv2_flags[@]}"; do
      tests_with_versions+=("run_test_for_versions $test $version_combo $lnv2")
    done
  done
done

parsed_test_commands=$(printf "%s\n" "${tests_with_versions[@]}")

parallel_args=()

if [ -z "${CI:-}" ] && [[ -t 1 ]] && [ -z "${FM_TEST_CI_ALL_DISABLE_ETA:-}" ]; then
  parallel_args+=(--eta)
fi

default_parallel_jobs=$(($(nproc) / 3 + 1))

if [ -n "${FM_TEST_CI_ALL_JOBS:-}" ]; then
  # when specifically set, use the env var
  parallel_args+=(--jobs "${FM_TEST_CI_ALL_JOBS}")
elif [ -n "${CI:-}" ] || [ "${CARGO_PROFILE:-}" == "ci" ]; then
  # Devimint tests are process-heavy; stay below the machine becoming too overloaded to reliably run tests.
  parallel_args+=(--jobs "${default_parallel_jobs}")
else
  # on dev computers default to `num_cpus / 3 + 1` max parallel jobs
  parallel_args+=(--jobs "${default_parallel_jobs}")
fi
parallel_args+=(--timeout "${FM_TEST_CI_ALL_TIMEOUT:-360}")

parallel_args+=(--load "${FM_TEST_CI_ALL_MAX_LOAD:-$(($(nproc)))}")

# --delay to let nix start extracting and bump the load
# usually not needed, as '--jobs' will keep a cap on the load anyway
parallel_args+=(--delay "${FM_TEST_CI_ALL_DELAY:-.5}")

tmpdir=$(mktemp --tmpdir -d XXXXX)
trap 'rm -r $tmpdir' EXIT
joblog="$tmpdir/joblog"

PATH="$(pwd)/scripts/dev/run-test/:$PATH"

parallel_args+=(
  --halt-on-error 1
  --joblog "$joblog"
)

>&2 echo "## Starting all tests in parallel..."
>&2 echo "parallel ${parallel_args[*]}"

# --memfree to make sure tests have enough memory to run
# --nice to let you browse twitter without lag while the tests are running
shuffled_test_commands=$(echo "$parsed_test_commands" | shuf)
if [ -n "${FM_BACKCOMPAT_TEST_SAMPLE_PERCENT:-}" ]; then
  total=$(echo "$shuffled_test_commands" | wc -l)
  count=$(( (total * FM_BACKCOMPAT_TEST_SAMPLE_PERCENT + 99) / 100 ))
  >&2 echo "## Sampling $count out of $total tests (${FM_BACKCOMPAT_TEST_SAMPLE_PERCENT}%)"
  shuffled_test_commands=$(echo "$shuffled_test_commands" | head -n "$count" || true)
fi

echo "$shuffled_test_commands" | if parallel \
  "${parallel_args[@]}" ; then
  >&2 echo "All tests successful"
else
  >&2 echo "Some tests failed:"
  awk '{ if($7 != "0") print $0 "\n" }' < "$joblog"
  >&2 echo "Search for '## FAIL' to find the end of the failing test"
  exit 1
fi
