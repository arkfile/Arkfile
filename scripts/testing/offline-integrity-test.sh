#!/bin/bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=../setup/build-config.sh
source "$SCRIPT_DIR/../setup/build-config.sh"
# Runs as the developer, never root: the production group builds TypeScript and
# WASM artifacts inside the repository. See scripts/testing/testing-common.sh.
# shellcheck source=testing-common.sh
source "$SCRIPT_DIR/testing-common.sh"
testing_refuse_root "offline-integrity-test.sh"
TEST_ROOT=""
FUZZ_TIME="${ARKFILE_INTEGRITY_FUZZ_TIME:-2s}"
FUZZ_COMMAND_TIMEOUT="${ARKFILE_INTEGRITY_FUZZ_COMMAND_TIMEOUT:-90s}"
SELECTED_GROUP="${1:-all}"
TESTS_RUN=0
TESTS_PASSED=0

log_info() {
    printf '[INFO] %s\n' "$1"
}

log_ok() {
    printf '[OK] %s\n' "$1"
}

log_error() {
    printf '[X] %s\n' "$1" >&2
}

cleanup() {
    if [ -n "$TEST_ROOT" ] && [ -d "$TEST_ROOT" ]; then
        rm -rf "$TEST_ROOT"
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
    printf 'Usage: %s [all|conformance|parsers|fuzz|state|race|analyzers|production|kotlin]\n' "$0"
}

require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        log_error "Required command not found: $1"
        return 1
    fi
}

require_file() {
    if [ ! -f "$1" ]; then
        log_error "Required local build artifact not found: $1"
        return 1
    fi
}

require_kotlin_jdk21() {
    local temurin="/tmp/arkfile-kotlin-build/jdk-21"
    if [ -x "$temurin/bin/java" ]; then
        export JAVA_HOME="$temurin"
        export PATH="$temurin/bin:${PATH}"
        return 0
    fi
    if command -v java >/dev/null 2>&1 && java -version 2>&1 | grep -Eq 'version "21'; then
        return 0
    fi
    log_error "JDK 21 is required for Kotlin integrity checks"
    log_error "Install Temurin 21 with: bash scripts/setup/ensure-temurin-jdk21.sh"
    return 1
}

preflight() {
    cd "$PROJECT_ROOT" || return 1

    case "$SELECTED_GROUP" in
        all|conformance|parsers|fuzz|state|race|analyzers|production|kotlin) ;;
        help|-h|--help)
            usage
            exit 0
            ;;
        *)
            usage
            log_error "Unknown integrity group: $SELECTED_GROUP"
            return 1
            ;;
    esac

    require_command go || return 1
    if [ "$SELECTED_GROUP" = "all" ] || [ "$SELECTED_GROUP" = "conformance" ] || [ "$SELECTED_GROUP" = "parsers" ] || [ "$SELECTED_GROUP" = "production" ]; then
        bun_cmd="$(find_bun_binary || true)"
        if [ -z "$bun_cmd" ] || ! require_bun_zig_build "$bun_cmd"; then
            log_error "Bun 1.3.x (last Zig-built line) is required"
            return 1
        fi
        export PATH="$(dirname "$bun_cmd"):${PATH}"
    fi
    if [ "$SELECTED_GROUP" = "all" ] || [ "$SELECTED_GROUP" = "fuzz" ]; then
        require_command timeout || return 1
    fi
    require_command grep || return 1
    require_file "$PROJECT_ROOT/go.mod" || return 1
    if [ "$SELECTED_GROUP" = "all" ] || [ "$SELECTED_GROUP" = "conformance" ] || [ "$SELECTED_GROUP" = "fuzz" ]; then
        require_file "$PROJECT_ROOT/crypto/testdata/crypto-conformance-v2.json" || return 1
    fi
    if [ "$SELECTED_GROUP" = "all" ] || [ "$SELECTED_GROUP" = "conformance" ]; then
        require_file "$PROJECT_ROOT/subbridge/testdata/protocol-v1.json" || return 1
        require_file "$PROJECT_ROOT/crypto/testdata/argon2-conformance-vectors.json" || return 1
    fi
    if [ "$SELECTED_GROUP" = "all" ] || [ "$SELECTED_GROUP" = "kotlin" ] || [ "$SELECTED_GROUP" = "parsers" ]; then
        require_file "$PROJECT_ROOT/clients/kotlin/gradlew" || return 1
        require_kotlin_jdk21 || return 1
    fi

    source "$PROJECT_ROOT/scripts/setup/build-config.sh"
    init_fido_paths

    require_file "$PROJECT_ROOT/$LIBOPAQUE_A" || return 1
    require_file "$PROJECT_ROOT/$LIBOPRF_A" || return 1
    require_file "$PROJECT_ROOT/$LIBSODIUM_A" || return 1
    require_file "$FIDO_PREFIX/lib/libfido2.a" || return 1
    require_file "$FIDO_PREFIX/lib/libcbor.a" || return 1

    export CGO_ENABLED=1
    export CGO_CFLAGS
    export CGO_LDFLAGS
    CGO_CFLAGS="$(cli_fido_cgo_cflags)"
    CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$PROJECT_ROOT")"

    # Cap Go/fuzz workers at half of online CPUs (minimum 1).
    export GOMAXPROCS
    GOMAXPROCS="$(get_parallel_jobs)"

    TEST_ROOT="$(mktemp -d /tmp/arkfile-offline-integrity.XXXXXX)" || return 1
    log_ok "Offline integrity preflight passed (GOMAXPROCS=$GOMAXPROCS)"
}

run_group() {
    local name="$1"
    local function_name="$2"

    if [ "$SELECTED_GROUP" != "all" ] && [ "$SELECTED_GROUP" != "$name" ]; then
        return 0
    fi

    TESTS_RUN=$((TESTS_RUN + 1))
    printf '\n[RUN] %s\n' "$name"
    if "$function_name"; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        log_ok "$name"
    else
        log_error "$name"
    fi
}

run_conformance() {
    go test ./crypto -run '^(TestBuildChunkAAD_CrossLanguageVector|TestAADSharedFixture|TestPasswordKDFConformance|TestAESGCMSharedFixture|TestOwnerEnvelopeSharedFixtureDecrypt|TestShareEnvelopeSharedFixture(Decrypt|RejectsTampering)|TestArgon2ConformanceFixture|TestMetadataFieldSharedFixture|TestCryptoFixtureBytesPinned)$' -count=1 || return 1
    go test ./subbridge -count=1 || return 1
    local bridge_fixture="${SUBSCRIPTION_BRIDGE_REPO:-$PROJECT_ROOT/../SubscriptionBridge}/fixtures/protocol-v1.json"
    if [ -f "$bridge_fixture" ]; then
        if ! cmp -s "$PROJECT_ROOT/subbridge/testdata/protocol-v1.json" "$bridge_fixture"; then
            log_error "subbridge/testdata/protocol-v1.json drifted from $bridge_fixture"
            return 1
        fi
        log_info "Verified byte-identical protocol-v1.json against $bridge_fixture"
    fi
    go test ./billing -run '^TestValidBridgeIdentifierBoundaries$' -count=1 || return 1
    (
        cd client/static/js || exit 1
        bun test \
            src/__tests__/aad.test.ts \
            src/__tests__/argon2-conformance.test.ts \
            src/__tests__/aes-gcm-conformance.test.ts \
            src/__tests__/aes-gcm.test.ts \
            src/__tests__/file-encryption.test.ts \
            src/__tests__/metadata-helpers.test.ts \
            src/__tests__/owner-envelope.test.ts \
            src/__tests__/share-envelope-conformance.test.ts \
            src/__tests__/metadata-conformance.test.ts
    )
}

run_parser_regressions() {
    go test ./crypto ./cmd/arkfile-client \
        -run '^(TestParsePasswordEnvelopeErrors|TestDeriveShareKey_InvalidSalt(Length|Encoding)|TestIssueShareTicket_RejectsBadInputs|TestVerifyShareTicket_Rejects(Malformed|WrongEntityID|WrongShareID|Expired|FutureIssuedAt|TamperedTicket|WrongKey)|TestParseShareEnvelope_(MissingFEK|MissingDownloadToken|InvalidJSON)|TestParseBundle_(InvalidMagic|InvalidVersion|InvalidJSON|TruncatedFile|NonexistentFile|HeaderTooLarge)|TestDecryptBlobCommand_RejectsBundleMissingOwnerUsername|TestReadAccountKeyFromFileRejectsBroadPermissions)$' \
        -count=1 || return 1
    (
        cd client/static/js || exit 1
        bun test src/__tests__/metadata-helpers.test.ts src/__tests__/owner-envelope.test.ts src/__tests__/share-crypto.test.ts
    ) || return 1
    (
        cd clients/kotlin || exit 1
        ./gradlew :shared:jvmTest --tests net.arkfile.app.BundleParserTest --tests net.arkfile.app.ConformanceTest
    )
}

run_kotlin_conformance() {
    local interop_dir="$TEST_ROOT/bundle-interop"
    mkdir -p "$interop_dir" || return 1
    ARKFILE_BUNDLE_INTEROP_DIR="$interop_dir" go test ./cmd/arkfile-client -run '^TestBundleInteropWithKotlin$' -count=1 || return 1
    (
        cd clients/kotlin || exit 1
        ARKFILE_BUNDLE_INTEROP_DIR="$interop_dir" ./gradlew :shared:jvmTest :shared:jvmSanitizerTest
    ) || return 1
    ARKFILE_BUNDLE_INTEROP_DIR="$interop_dir" go test ./cmd/arkfile-client -run '^TestBundleInteropWithKotlin$' -count=1
}

run_short_fuzzing() {
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./crypto -run '^$' -fuzz '^FuzzParseFEKEnvelopeHeader$' -fuzztime="$FUZZ_TIME" || return 1
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./crypto -run '^$' -fuzz '^FuzzDecryptFEK$' -fuzztime="$FUZZ_TIME" || return 1
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./crypto -run '^$' -fuzz '^FuzzParseShareEnvelope$' -fuzztime="$FUZZ_TIME" || return 1
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./crypto -run '^$' -fuzz '^FuzzVerifyShareTicket$' -fuzztime="$FUZZ_TIME" || return 1
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./cmd/arkfile-client -run '^$' -fuzz '^FuzzParseBundle$' -fuzztime="$FUZZ_TIME" || return 1
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./auth -run '^$' -fuzz '^FuzzCreateRegistrationResponse$' -fuzztime="$FUZZ_TIME" || return 1
    timeout "$FUZZ_COMMAND_TIMEOUT" go test ./auth -run '^$' -fuzz '^FuzzCreateCredentialResponse$' -fuzztime="$FUZZ_TIME"
}

run_state_invariants() {
    go test ./database -count=1 || return 1
    go test ./handlers \
        -run '^(TestClaimUploadCompletionIsSingleWinner|TestReleaseUploadCompletionClaimOnlyReopensCompletingState|TestDownloadShareChunk_AtomicDoubleSpendBlocked|TestDownloadShareChunk_AtomicConditionalFailure|TestSubscriptionBridgeWebhookHandler|TestCreateSubscriptionCheckoutHandler|TestCreateInvoiceHandler_ConflictWhenSubscribed|TestListSubscriptionPlansHandler)' \
        -count=1 || return 1
    go test ./billing \
        -run '^(TestValidateSubscriptionBridgePayloadRejectsMalformedWireValues|TestProcessSubscriptionBridgeCallback_(ActivatedCreatesSubscription|Idempotent|RejectsCheckoutMismatch|PastDueSetsTimestamp|IgnoresOutOfOrderAndFindsExpiredRow|RenewedClearsPastDue|CanceledAndExpired|StoresExactRawBodyHash)|TestProcessSubscriptionBridgeSnapshot_LifecycleAndReplay|TestProcessPayment_ConcurrentCreditsNoLostUpdates|TestGiftCredits_ConcurrentNoLostUpdates|TestSettlePaymentInvoice_ConcurrentSingleWinner|TestSettleOneUser_PreservesConcurrentTickAndBlocksDoubleDrain)$' \
        -count=1 || return 1
    go test ./logging -run '^TestSecurityEventSensitiveDataExclusion$' -count=1
}

run_race_invariants() {
    go test -race ./database ./handlers ./billing \
        -run '^(TestExecBatch.*|TestRequestBatch.*|TestStrictRqliteDriver.*|TestClaimUploadCompletionIsSingleWinner|TestReleaseUploadCompletionClaimOnlyReopensCompletingState|TestDownloadShareChunk_AtomicDoubleSpendBlocked|TestDownloadShareChunk_AtomicConditionalFailure|TestProcessSubscriptionBridgeCallback_ConcurrentIdempotency|TestProcessPayment_ConcurrentCreditsNoLostUpdates|TestGiftCredits_ConcurrentNoLostUpdates|TestSettlePaymentInvoice_ConcurrentSingleWinner|TestSettleOneUser_PreservesConcurrentTickAndBlocksDoubleDrain)$' \
        -count=1
}

run_analyzers() {
    go test ./internal/analysis/arkfilechecks ./cmd/arkfile-analyzers -count=1 || return 1
    go run ./cmd/arkfile-analyzers ./...
}

expect_wasm_build_rejection() {
    local label="$1"
    shift
    local output="$TEST_ROOT/${label}.log"

    if env "$@" bash scripts/setup/build-libopaque-wasm.sh >"$output" 2>&1; then
        log_error "WASM build accepted forbidden profile: $label"
        return 1
    fi
    log_ok "WASM build rejected forbidden profile: $label"
}

run_production_profiles() {
    go test ./config ./utils -run 'Production|IsProduction' -count=1 || return 1
    bash scripts/testing/test-typescript.sh build || return 1

    expect_wasm_build_rejection norandom \
        LIBOPAQUE_DEFINES=-DNORANDOM \
        ARKFILE_ALLOW_WASM_TRACE=true || return 1
    expect_wasm_build_rejection unapproved-trace \
        LIBOPAQUE_DEFINES=-DTRACE \
        ARKFILE_ALLOW_WASM_TRACE=false || return 1

    local production_script
    for production_script in \
        scripts/local-deploy.sh \
        scripts/local-update.sh \
        scripts/setup/vps-first-deploy.sh \
        scripts/setup/vps-update.sh; do
        if ! grep -Eq '^[[:space:]]*unset LIBOPAQUE_DEFINES' "$production_script"; then
            log_error "Production-like script does not clear LIBOPAQUE_DEFINES: $production_script"
            return 1
        fi
        if grep -Eq 'ARKFILE_ALLOW_WASM_TRACE[[:space:]]*=[[:space:]]*true' "$production_script"; then
            log_error "Production-like script enables WASM trace permission: $production_script"
            return 1
        fi
    done
}

main() {
    if ! preflight; then
        exit 1
    fi

    run_group conformance run_conformance
    run_group parsers run_parser_regressions
    run_group fuzz run_short_fuzzing
    run_group state run_state_invariants
    run_group race run_race_invariants
    run_group analyzers run_analyzers
    run_group production run_production_profiles
    run_group kotlin run_kotlin_conformance

    printf '\n[STATS] Offline integrity results\n'
    printf 'Groups run:    %d\n' "$TESTS_RUN"
    printf 'Groups passed: %d\n' "$TESTS_PASSED"
    printf 'Groups failed: %d\n' "$((TESTS_RUN - TESTS_PASSED))"

    if [ "$TESTS_RUN" -eq "$TESTS_PASSED" ]; then
        log_ok "All selected offline integrity groups passed"
        exit 0
    fi
    exit 1
}

main "$@"
