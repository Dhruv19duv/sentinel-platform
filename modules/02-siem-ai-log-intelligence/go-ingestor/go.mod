module github.com/sentinel-platform/siem-ingestor

go 1.21

require (
	github.com/Shopify/sarama v1.42.0
	github.com/elastic/go-elasticsearch/v8 v8.11.0
	github.com/go-redis/redis/v8 v8.11.5
	github.com/google/uuid v1.4.0
	github.com/gorilla/mux v1.8.1
	github.com/json-iterator/go v1.1.12
	github.com/prometheus/client_golang v1.17.0
	github.com/rs/zerolog v1.31.0
	github.com/spf13/cobra v1.8.0
	github.com/spf13/viper v1.18.1
	go.uber.org/ratelimit v0.3.0
	gopkg.in/yaml.v3 v3.0.1
)
