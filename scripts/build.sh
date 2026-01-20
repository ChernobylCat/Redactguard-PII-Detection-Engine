#!/bin/bash
# build.sh - Build RedactGuard for various platforms
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Build Rust engine
build_rust() {
    log_info "Building Rust engine..."
    cd "$PROJECT_ROOT/engine"
    
    # Debug build for development
    if [[ "${BUILD_MODE:-release}" == "debug" ]]; then
        cargo build
        log_info "Debug build complete: target/debug/libredact_engine.so"
    else
        # Release build with optimizations
        RUSTFLAGS="-C target-cpu=native" cargo build --release
        log_info "Release build complete: target/release/libredact_engine.so"
    fi
}

# Build Go API
build_go() {
    log_info "Building Go API..."
    cd "$PROJECT_ROOT/api"
    
    # Set CGO flags for Rust library
    export CGO_ENABLED=1
    export CGO_LDFLAGS="-L$PROJECT_ROOT/engine/target/release -lredact_engine -ldl -lm -lpthread"
    
    if [[ "${BUILD_MODE:-release}" == "debug" ]]; then
        go build -o "$PROJECT_ROOT/bin/redactguard" ./cmd/server
    else
        go build -ldflags="-s -w" -o "$PROJECT_ROOT/bin/redactguard" ./cmd/server
    fi
    
    log_info "Go build complete: bin/redactguard"
}

# Run tests
run_tests() {
    log_info "Running Rust tests..."
    cd "$PROJECT_ROOT/engine"
    cargo test --release
    
    log_info "Running Go tests..."
    cd "$PROJECT_ROOT/api"
    go test -v ./...
}

# Run benchmarks
run_benchmarks() {
    log_info "Running Rust benchmarks..."
    cd "$PROJECT_ROOT/engine"
    cargo bench
    
    log_info "Running Go benchmarks..."
    cd "$PROJECT_ROOT/api"
    go test -bench=. -benchmem ./...
}

# Build Docker image
build_docker() {
    log_info "Building Docker image..."
    cd "$PROJECT_ROOT"
    docker build -f deploy/docker/Dockerfile.sidecar -t redactguard/sidecar:latest .
    log_info "Docker image built: redactguard/sidecar:latest"
}

# Clean build artifacts
clean() {
    log_info "Cleaning build artifacts..."
    rm -rf "$PROJECT_ROOT/engine/target"
    rm -rf "$PROJECT_ROOT/bin"
    rm -rf "$PROJECT_ROOT/api/vendor"
    log_info "Clean complete"
}

# Print usage
usage() {
    echo "Usage: $0 [command]"
    echo ""
    echo "Commands:"
    echo "  rust      Build Rust engine only"
    echo "  go        Build Go API only"
    echo "  all       Build everything"
    echo "  test      Run all tests"
    echo "  bench     Run benchmarks"
    echo "  docker    Build Docker image"
    echo "  clean     Clean build artifacts"
    echo ""
    echo "Environment variables:"
    echo "  BUILD_MODE=debug|release (default: release)"
}

# Main
main() {
    mkdir -p "$PROJECT_ROOT/bin"
    
    case "${1:-all}" in
        rust)
            build_rust
            ;;
        go)
            build_go
            ;;
        all)
            build_rust
            build_go
            ;;
        test)
            run_tests
            ;;
        bench)
            run_benchmarks
            ;;
        docker)
            build_docker
            ;;
        clean)
            clean
            ;;
        help|--help|-h)
            usage
            ;;
        *)
            log_error "Unknown command: $1"
            usage
            exit 1
            ;;
    esac
}

main "$@"
