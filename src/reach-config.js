'use strict';
module.exports = {
  prefix: 'zovoFlywayLiquibase',
  triesKey: 'zovoFlywayLiquibase.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditFlywayLiquibaseConfig', title: 'Audit Flyway and Liquibase config', command: 'zovoFlywayLiquibase.auditFlywayLiquibaseConfig' },
    { id: 'diffFlywayLiquibaseConfig', title: 'Compare two DB migration configs', command: 'zovoFlywayLiquibase.diffFlywayLiquibaseConfig' },
    { id: 'exportFlywayLiquibaseInventory', title: 'Export DB migration inventory', command: 'zovoFlywayLiquibase.exportFlywayLiquibaseInventory' },
  ],
};
