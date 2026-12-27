# Trino Plugin Compatibility Matrix

Generated at `2026-12-27T14:45:06.975222967Z` for 60 plugins.
For interactive filtering, Trino version lookup, and per-type caveats,
open `docs/index.html`.

| Plugin                      | Plugin Types                  | Source      | Version | Trino | Tier      | Read    | Filter  | DML     | DDL     | Complex Types | Auth                                       |
| --------------------------- | ----------------------------- | ----------- | ------- | ----- | --------- | ------- | ------- | ------- | ------- | ------------- | ------------------------------------------ |
| AI Functions                | connector                     | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | ?             | Token / API Key                            |
| Alluxio Blob Cache          | blob-cache                    | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Amazon Redshift             | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, AWS Credentials / IAM |
| Apache Cassandra            | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Apache DataSketches         | connector                     | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | ?             | -                                          |
| Apache Druid                | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Apache Hive                 | connector, functions          | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Azure AD / Entra ID, OAuth2                |
| Apache Hudi                 | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | Azure AD / Entra ID, OAuth2                |
| Apache Iceberg              | connector, functions          | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Azure AD / Entra ID, OAuth2                |
| Apache Ignite               | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Apache Kafka                | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | no      | ?             | Username / Password, mTLS                  |
| Apache Pinot                | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | Username / Password, mTLS                  |
| Apache Ranger               | access-control                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Black Hole                  | connector                     | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | partial | partial | ?             | -                                          |
| ClickHouse                  | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Delta Lake                  | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Azure AD / Entra ID, OAuth2                |
| DuckDB                      | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Elasticsearch               | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | Username / Password, AWS Credentials / IAM |
| Exasol                      | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Faker                       | connector                     | builtin     | 484     | 484   | container | full    | no      | no      | partial | partial       | -                                          |
| Filesystem Exchange Manager | exchange-manager              | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | Azure AD / Entra ID, AWS Credentials / IAM |
| Filesystem Spooling Manager | spooling-manager              | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | Azure AD / Entra ID, OAuth2                |
| Geospatial Functions        | functions, types              | builtin     | 484     | 484   | container | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Google BigQuery             | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Cloud IAM, Username / Password             |
| Google Sheets               | connector                     | builtin     | 484     | 484   | spi_only  | partial | no      | partial | n/a     | ?             | Cloud IAM                                  |
| Grafana Loki                | connector                     | builtin     | 484     | 484   | spi_only  | partial | no      | n/a     | n/a     | ?             | -                                          |
| HDFS Exchange Manager       | exchange-manager              | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| HTTP Event Listener         | event-listener                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| JMX                         | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | -                                          |
| Kafka Event Listener        | event-listener                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Lakehouse                   | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Azure AD / Entra ID, OAuth2                |
| LDAP Group Provider         | group-provider                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | LDAP                                       |
| MariaDB                     | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Memory                      | connector                     | builtin     | 484     | 484   | container | full    | no      | partial | partial | partial       | -                                          |
| Memory Blob Cache           | blob-cache                    | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Ml                          | functions, types              | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| MongoDB                     | connector, functions, types   | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | mTLS                                       |
| MySQL                       | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| MySQL Event Listener        | event-listener                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Open Policy Agent (OPA)     | access-control                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | Cloud IAM                                  |
| OpenLineage Event Listener  | event-listener                | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | Token / API Key                            |
| OpenSearch                  | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | Username / Password, AWS Credentials / IAM |
| Oracle                      | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Password Authenticators     | authenticator, group-provider | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | LDAP                                       |
| PostgreSQL                  | connector                     | builtin     | 484     | 484   | container | full    | full    | partial | partial | no            | Username / Password, mTLS                  |
| Prometheus                  | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | Username / Password, Token / API Key       |
| Python Functions            | language-function-engine      | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Redis                       | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | Username / Password, mTLS                  |
| Resource Group Managers     | resource-group-manager        | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Session Property Managers   | session-property-manager      | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | Username / Password                        |
| SingleStore                 | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Snowflake                   | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| SQL Server                  | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | partial | partial | ?             | Username / Password, mTLS                  |
| Teradata Functions          | functions                     | builtin     | 484     | 484   | spi_only  | n/a     | n/a     | n/a     | n/a     | n/a           | -                                          |
| Thrift                      | connector                     | builtin     | 484     | 484   | spi_only  | partial | partial | n/a     | n/a     | ?             | -                                          |
| TPC-DS                      | connector                     | builtin     | 484     | 484   | spi_only  | partial | no      | n/a     | n/a     | ?             | -                                          |
| TPC-H                       | connector                     | builtin     | 484     | 484   | container | full    | no      | n/a     | n/a     | n/a           | -                                          |
| Trino Cloud (AWS)           | connector                     | third-party | v1.0    | 484   | spi_only  | partial | partial | partial | n/a     | ?             | AWS Credentials / IAM, Cloud IAM           |
| Trino Git                   | connector                     | third-party | v1.1    | 484   | container | full    | no      | n/a     | n/a     | n/a           | Username / Password, Token / API Key       |
| Trino OpenAPI               | connector                     | third-party | v2.2    | 484   | spi_only  | partial | partial | partial | n/a     | ?             | Username / Password, Bearer Token          |
