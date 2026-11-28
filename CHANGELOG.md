# Changelog

## 0.1.0 - 2026-11-28

- Initial release of Flyway & Liquibase Auditor for VS Code.
- Offline static parser for `flyway.conf`, `flyway.toml`, `liquibase.properties`, `liquibase.yaml`, `liquibase.yml`, `db.changelog-master.xml`, `db.changelog.xml`, `db.changelog-master.yaml`, `db.changelog-master.yml`, `db.changelog.yaml` and `db.changelog.yml`.
- Security and hygiene checks for hardcoded DB credentials, `cleanDisabled=false`, insecure JDBC TLS flags, destructive DDL without rollback, XML DTDs, `outOfOrder`, `validateOnMigrate=false`, `runAlways`, missing rollbacks and hardcoded user paths.
- Local Pro tools (1 free try each): Markdown security audit, config diff and Markdown/CSV inventory export.
