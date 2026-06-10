#!/usr/bin/env bash
# ============================================================
# SENTINEL Platform — Local Kubernetes Deployment
# Deploys to Kind (default) or Minikube for local testing
# ============================================================
set -euo pipefail

SENTINEL_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
CLUSTER_TYPE="${1:-kind}"          # kind | minikube
ACTION="${2:-deploy}"              # deploy | destroy | reset | test
HELM_CHART="$SENTINEL_DIR/deploy/helm/sentinel"
NAMESPACE="sentinel-system"
RELEASE_NAME="sentinel-local"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()   { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
fail()  { echo -e "${RED}[FAIL]${NC} $1"; exit 1; }

# ============================================================
# Pre-flight checks
# ============================================================
check_deps() {
    log "Checking prerequisites..."

    command -v docker  >/dev/null 2>&1 || fail "Docker is required: https://docs.docker.com/get-docker/"
    command -v helm    >/dev/null 2>&1 || fail "Helm is required: https://helm.sh/docs/intro/install/"
    command -v kubectl >/dev/null 2>&1 || fail "kubectl is required: https://kubernetes.io/docs/tasks/tools/"

    if [ "$CLUSTER_TYPE" = "kind" ]; then
        command -v kind >/dev/null 2>&1 || fail "Kind is required: https://kind.sigs.k8s.io/docs/user/quick-start/#installation"
    elif [ "$CLUSTER_TYPE" = "minikube" ]; then
        command -v minikube >/dev/null 2>&1 || fail "Minikube is required: https://minikube.sigs.k8s.io/docs/start/"
        command -v minikube >/dev/null 2>&1 && minikube status 2>/dev/null || fail "Minikube must be running: minikube start"
    fi

    log "All prerequisites met."
}

# ============================================================
# Cluster management
# ============================================================
create_cluster() {
    log "Creating $CLUSTER_TYPE cluster..."

    case "$CLUSTER_TYPE" in
        kind)
            local config_file="/tmp/sentinel-kind-config.yaml"
            cat > "$config_file" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: sentinel
nodes:
- role: control-plane
  extraPortMappings:
  - containerPort: 30080  # API Gateway
    hostPort: 8000
  - containerPort: 30081  # Dashboard
    hostPort: 8080
- role: worker
  extraMounts:
  - hostPath: /data/sentinel/pcap
    containerPath: /data/sentinel/pcap
EOF
            mkdir -p /data/sentinel/pcap
            kind create cluster --config "$config_file" 2>&1
            ;;
        minikube)
            minikube start \
                --cpus=4 \
                --memory=8192 \
                --kubernetes-version=v1.28.0 \
                --addons=ingress,default-storageclass,metrics-server 2>&1
            ;;
    esac

    # Verify cluster
    kubectl cluster-info --context kind-sentinel 2>/dev/null || kubectl cluster-info 2>/dev/null || {
        fail "Cluster not accessible. Check kubeconfig."
    }

    log "$CLUSTER_TYPE cluster 'sentinel' created."
}

destroy_cluster() {
    log "Destroying $CLUSTER_TYPE cluster..."
    case "$CLUSTER_TYPE" in
        kind) kind delete cluster --name sentinel 2>&1 ;;
        minikube) minikube delete 2>&1 ;;
    esac
    log "Cluster destroyed."
}

# ============================================================
# Helm setup
# ============================================================
setup_helm() {
    log "Setting up Helm repositories..."
    helm repo add bitnami https://charts.bitnami.com/bitnami 2>/dev/null || true
    helm repo add elastic https://helm.elastic.co 2>/dev/null || true
    helm repo add prometheus-community https://prometheus-community.github.io/helm-charts 2>/dev/null || true
    helm repo update 2>&1
}

deploy_helm() {
    log "Deploying SENTINEL Helm chart..."

    # Build dependencies (Bitnami charts)
    cd "$HELM_CHART"
    helm dependency build 2>&1 || warn "helm dep build failed — some sub-charts may not be available"
    cd "$SENTINEL_DIR"

    # Determine ingress host based on cluster type
    local ingress_host="sentinel.local"
    if [ "$CLUSTER_TYPE" = "kind" ]; then
        ingress_host="localhost"
    fi

    # Deploy with local overrides
    helm upgrade --install "$RELEASE_NAME" "$HELM_CHART" \
        --namespace "$NAMESPACE" \
        --create-namespace \
        --set global.environment=development \
        --set global.imageTag=latest \
        --set global.imagePullPolicy=IfNotPresent \
        --set ingress.host="$ingress_host" \
        --set ingress.tls.enabled=false \
        --set secrets.dbPassword=sentinel123 \
        --set secrets.jwtSecret=dev-jwt-secret \
        --set secrets.apiKey=dev-api-key \
        --set secrets.redisPassword=sentinel123 \
        --set monitoring.enabled=false \
        --set postgresql.auth.password=sentinel123 \
        --set redis.auth.password=sentinel123 \
        --wait \
        --timeout 10m \
        2>&1

    log "Helm release '$RELEASE_NAME' deployed in namespace '$NAMESPACE'."
}

# ============================================================
# Expose services for local access
# ============================================================
expose_services() {
    log "Setting up port-forwarding for local access..."

    # Both Kind and Minikube need port-forwarding since services are ClusterIP/LoadBalancer
    # (Kind doesn't provision real LBs, Minikube's tunnel can be unreliable)
    kubectl port-forward -n "$NAMESPACE" \
        "service/${RELEASE_NAME}-api" 8000:8000 &
    kubectl port-forward -n "$NAMESPACE" \
        "service/${RELEASE_NAME}-dashboard" 8080:80 &

    log "Port-forwards started in background:"
    log "  localhost:8000 → API Gateway (http://localhost:8000/api/v1)"
    log "  localhost:8080 → Dashboard (http://localhost:8080)"
    log ""
    log "Run 'kill %1 %2' to stop port-forwards when done."
}

# ============================================================
# Status check
# ============================================================
check_status() {
    log "Checking deployment status..."
    echo ""
    echo "═══ Pods ═══"
    kubectl get pods -n "$NAMESPACE" -o wide 2>/dev/null || echo "No pods found"
    echo ""
    echo "═══ Services ═══"
    kubectl get svc -n "$NAMESPACE" 2>/dev/null || echo "No services found"
    echo ""
    echo "═══ PVCs ═══"
    kubectl get pvc -n "$NAMESPACE" 2>/dev/null || echo "No PVCs found"
    echo ""
    echo "═══ CronJobs ═══"
    kubectl get cronjob -n "$NAMESPACE" 2>/dev/null || echo "No cronjobs found"
    echo ""
    echo "═══ DaemonSets ═══"
    kubectl get ds -n "$NAMESPACE" 2>/dev/null || echo "No daemonsets found"

    local ready
    ready=$(kubectl get pods -n "$NAMESPACE" --field-selector=status.phase=Running -o name 2>/dev/null | wc -l)
    local total
    total=$(kubectl get pods -n "$NAMESPACE" -o name 2>/dev/null | wc -l)
    echo ""
    log "Pods ready: $ready/$total"
}

# ============================================================
# Run the E2E test suite
# ============================================================
run_tests() {
    log "Running end-to-end tests..."
    bash "$SENTINEL_DIR/deploy/scripts/e2e_test.sh" 2>&1 || {
        warn "Some E2E tests failed (expected if services aren't fully ready)"
    }
}

# ============================================================
# Reset: destroy and redeploy
# ============================================================
reset_all() {
    destroy_cluster
    create_cluster
    setup_helm
    deploy_helm
    sleep 10
    check_status
    log "Reset complete. Run './deploy-local.sh kind test' to run tests."
}

# ============================================================
# MAIN
# ============================================================
main() {
    echo ""
    echo "╔═══════════════════════════════════════════╗"
    echo "║  SENTINEL — Local K8s Deployment          ║"
    echo "║  Cluster: $CLUSTER_TYPE                          ║"
    echo "╚═══════════════════════════════════════════╝"
    echo ""

    case "$ACTION" in
        deploy)
            check_deps
            create_cluster
            setup_helm
            deploy_helm
            sleep 10
            check_status
            expose_services
            log "Deployment complete! Run './deploy-local.sh $CLUSTER_TYPE test' to run E2E tests."
            echo ""
            echo "  Access points:"
            echo "    API Gateway:  http://localhost:8000/api/v1"
            echo "    Dashboard:    http://localhost:8080"
            echo "    Health check: http://localhost:8000/health"
            ;;
        destroy)
            destroy_cluster
            ;;
        reset)
            reset_all
            ;;
        test)
            check_deps
            run_tests
            ;;
        *)
            echo "Usage: $0 [kind|minikube] [deploy|destroy|reset|test]"
            echo ""
            echo "  kind      - Use Kind (default, lightweight)"
            echo "  minikube  - Use Minikube (more features)"
            echo "  deploy    - Create cluster and deploy (default)"
            echo "  destroy   - Tear down cluster"
            echo "  reset     - Destroy and redeploy"
            echo "  test      - Run E2E tests against existing deployment"
            exit 1
            ;;
    esac
}

main
