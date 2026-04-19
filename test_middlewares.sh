#!/bin/bash

echo "========================================"
echo "Argus Middleware Test Runner"
echo "========================================"

API_KEY=${JIDAR_API_KEY:-argus_env_491b41bcc413856f9429c22e6371adea}
BASE_URL=${JIDAR_BASE_URL:-http://localhost:7656}

echo "API Key: $API_KEY"
echo "Base URL: $BASE_URL"
echo ""

test_framework() {
    local name=$1
    local port=$2
    
    echo "========================================"
    echo "Testing $name"
    echo "========================================"
    
    if ! curl -s "http://localhost:$port/health" > /dev/null 2>&1; then
        echo "Server not running on port $port"
        return 1
    fi
    
    echo "1. Health check:"
    curl -s "http://localhost:$port/health" | jq .
    
    echo ""
    echo "2. Public endpoint:"
    curl -s "http://localhost:$port/" | jq .
    
    echo ""
    echo "3. Protected endpoint (should ingest to Argus):"
    curl -sv "http://localhost:$port/protected" 2>&1 | grep -E "(X-Argus|Verdict|reason)"
    
    echo ""
    echo "4. Test with SQLi pattern:"
    curl -s "http://localhost:$port/test?search='OR'1'='1" | jq .
    
    echo ""
}

echo "Available tests (servers must be running):"
echo "  - Gin:     port 8889  (go run test_gin.go)"
echo "  - Echo:    port 8890  (go run test_echo.go)"
echo "  - Chi:     port 8891  (go run test_chi.go)"
echo "  - Fiber:   port 8892  (go run test_fiber.go)"
echo "  - Net/HTTP: port 8893 (go run test_http.go)"
echo ""

# Check which servers are running and test them
for port in 8889 8890 8891 8892 8893; do
    if curl -s "http://localhost:$port/health" > /dev/null 2>&1; then
        case $port in
            8889) test_framework "Gin" 8889 ;;
            8890) test_framework "Echo" 8890 ;;
            8891) test_framework "Chi" 8891 ;;
            8892) test_framework "Fiber" 8892 ;;
            8893) test_framework "Net/HTTP" 8893 ;;
        esac
        echo ""
    fi
done

if [ $# -eq 0 ]; then
    echo "No test servers running."
    echo ""
    echo "To start a server, open a new terminal and run one of:"
    echo "  cd argus-go"
    echo "  JIDAR_API_KEY=$API_KEY go run test_gin.go"
    echo "  JIDAR_API_KEY=$API_KEY go run test_echo.go"
    echo "  JIDAR_API_KEY=$API_KEY go run test_chi.go"
    echo "  JIDAR_API_KEY=$API_KEY go run test_fiber.go"
    echo "  JIDAR_API_KEY=$API_KEY go run test_http.go"
fi