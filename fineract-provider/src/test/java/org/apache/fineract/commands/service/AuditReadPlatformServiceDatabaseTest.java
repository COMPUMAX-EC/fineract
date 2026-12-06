/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.fineract.commands.service;

import static org.apache.fineract.query.QMPermission.mPermission;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.querydsl.sql.SQLQueryFactory;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.apache.fineract.commands.data.AuditData;
import org.apache.fineract.commands.data.AuditSearchData;
import org.apache.fineract.commands.exception.CommandNotFoundException;
import org.apache.fineract.infrastructure.core.domain.FineractPlatformTenant;
import org.apache.fineract.infrastructure.core.serialization.FromJsonHelper;
import org.apache.fineract.infrastructure.core.service.ThreadLocalContextUtil;
import org.apache.fineract.infrastructure.security.service.PlatformSecurityContext;
import org.apache.fineract.test.querydsl.QuerydslDatabaseTest;
import org.apache.fineract.useradministration.domain.AppUser;
import org.apache.fineract.useradministration.service.AppUserReadPlatformService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestConstructor;
import org.springframework.test.context.TestConstructor.AutowireMode;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Runs {@link AuditReadPlatformService#retrieveAuditEntry} and {@link AuditReadPlatformService#retrieveSearchTemplate}
 * through the Spring proxy against a real database, so the query factory's {@code SpringConnectionProvider} fails here,
 * as in production, if a method is not transactional.
 */
@RequiredArgsConstructor
@TestConstructor(autowireMode = AutowireMode.ALL)
@Import(AuditReadPlatformServiceDatabaseTest.ServiceConfiguration.class)
class AuditReadPlatformServiceDatabaseTest extends QuerydslDatabaseTest {

    private static final long AUDIT_ID = 990_001L;
    private static final long ROLE_ID = 990_001L;
    private static final long CURRENT_USER_ID = 1L;
    private static final List<Long> PERMISSION_IDS = List.of(990_101L, 990_102L, 990_103L, 990_104L, 990_105L, 990_106L);
    private static final String ENTITY = "AAA_AUDIT_ENTITY";
    private static final String DATATABLE = "AAA_AUDIT_DATATABLE";
    private static final String NOT_A_CHECKER = "AAA_AUDIT_NOT_A_CHECKER";
    private static final String LIKE_WILDCARD = "AAA_AUDIT_LIKE_WILDCARD";
    private static final String READ_ONLY = "AAA_AUDIT_READ_ONLY";

    private final JdbcTemplate jdbcTemplate;
    private final AuditReadPlatformService auditReadPlatformService;
    private final AppUser currentUser;
    private final SQLQueryFactory queryFactory;
    private final PlatformTransactionManager transactionManager;

    @Configuration
    static class ServiceConfiguration {

        @Bean
        AppUser currentUser() {
            final AppUser headOfficeUser = mock(AppUser.class, Answers.RETURNS_DEEP_STUBS);
            when(headOfficeUser.getOffice().getHierarchy()).thenReturn(".");
            when(headOfficeUser.getId()).thenReturn(CURRENT_USER_ID);
            return headOfficeUser;
        }

        @Bean
        AuditReadPlatformService auditReadPlatformService(final JdbcTemplate jdbcTemplate, final SQLQueryFactory queryFactory,
                final AppUser currentUser) {
            final PlatformSecurityContext context = mock(PlatformSecurityContext.class);
            when(context.authenticatedUser()).thenReturn(currentUser);
            return new AuditReadPlatformServiceImpl(jdbcTemplate, context, new FromJsonHelper(), mock(AppUserReadPlatformService.class),
                    null, null, null, null, null, null, null, null, null, null, null, queryFactory);
        }
    }

    @BeforeEach
    void setUp() {
        ThreadLocalContextUtil.setTenant(new FineractPlatformTenant(1L, "default", "Default", "UTC", null));
        jdbcTemplate.update(
                "insert into m_portfolio_command_source (id, action_name, entity_name, office_id, resource_id, api_get_url, "
                        + "command_as_json, maker_id, made_on_date, made_on_date_utc, status, idempotency_key) "
                        + "values (?, 'CREATE', 'OFFICE', 1, 1, '/offices/1', '{}', 1, '2026-01-10 04:30:00', '2026-01-10 04:30:00', 1, ?)",
                AUDIT_ID, "audit-database-test");

        new TransactionTemplate(transactionManager).executeWithoutResult(status -> insertPermissions());

        jdbcTemplate.update("insert into m_role (id, name, description, is_disabled) values (?, 'Audit test checker', 'Audit test', false)",
                ROLE_ID);
        for (final Long permissionId : PERMISSION_IDS) {
            jdbcTemplate.update("insert into m_role_permission (role_id, permission_id) values (?, ?)", ROLE_ID, permissionId);
        }
        jdbcTemplate.update("insert into m_appuser_role (appuser_id, role_id) values (?, ?)", CURRENT_USER_ID, ROLE_ID);
    }

    @AfterEach
    void tearDown() {
        jdbcTemplate.update("delete from m_portfolio_command_source where id = ?", AUDIT_ID);
        jdbcTemplate.update("delete from m_appuser_role where role_id = ?", ROLE_ID);
        jdbcTemplate.update("delete from m_role_permission where role_id = ?", ROLE_ID);
        jdbcTemplate.update("delete from m_role where id = ?", ROLE_ID);
        for (final Long permissionId : PERMISSION_IDS) {
            jdbcTemplate.update("delete from m_permission where id = ?", permissionId);
        }
        when(currentUser.hasNotPermissionForAnyOf("ALL_FUNCTIONS", "CHECKER_SUPER_USER")).thenReturn(false);
        ThreadLocalContextUtil.reset();
    }

    @Test
    void retrievesTheEntryWithItsJoinedNames() {
        final AuditData data = auditReadPlatformService.retrieveAuditEntry(AUDIT_ID);

        assertEquals(AUDIT_ID, data.getId());
        assertEquals("CREATE", data.getActionName());
        assertEquals("OFFICE", data.getEntityName());
        assertEquals(1L, data.getResourceId());
        assertEquals("mifos", data.getMaker());
        assertEquals("Head Office", data.getOfficeName());
        assertEquals(1L, data.getOfficeId());
        assertEquals("Processed", data.getProcessingResult());
        assertEquals("/offices/1", data.getUrl());
    }

    @Test
    void throwsWhenTheEntryDoesNotExist() {
        assertThrows(CommandNotFoundException.class, () -> auditReadPlatformService.retrieveAuditEntry(AUDIT_ID + 1));
    }

    @Test
    void searchTemplateListsEachEntityOnceWithDatatablesLast() {
        final List<String> entityNames = auditReadPlatformService.retrieveSearchTemplate("audit").entityNames();

        assertThat(entityNames).doesNotHaveDuplicates().contains(ENTITY, DATATABLE, NOT_A_CHECKER, LIKE_WILDCARD)
                .doesNotContain(READ_ONLY);
        assertThat(entityNames).containsSubsequence(ENTITY, LIKE_WILDCARD, NOT_A_CHECKER);
        final int datatable = entityNames.indexOf(DATATABLE);
        assertThat(entityNames.indexOf(ENTITY)).isLessThan(datatable);
        assertThat(entityNames.indexOf(NOT_A_CHECKER)).isLessThan(datatable);
        assertThat(entityNames.indexOf(LIKE_WILDCARD)).isLessThan(datatable);
    }

    @Test
    void searchTemplateForALimitedCheckerListsOnlyTheUsersCheckerPermissions() {
        when(currentUser.hasNotPermissionForAnyOf("ALL_FUNCTIONS", "CHECKER_SUPER_USER")).thenReturn(true);

        final AuditSearchData template = auditReadPlatformService.retrieveSearchTemplate("makerchecker");

        assertThat(template.entityNames()).containsExactly(ENTITY, DATATABLE);
    }

    private void insertPermissions() {
        insertPermission(990_101L, "portfolio", "APPROVE_" + ENTITY + "_CHECKER", ENTITY, "APPROVE");
        insertPermission(990_102L, "portfolio", "CREATE_" + ENTITY, ENTITY, "CREATE");
        insertPermission(990_103L, "datatable", "CREATE_" + DATATABLE + "_CHECKER", DATATABLE, "CREATE");
        insertPermission(990_104L, "portfolio", "CREATE_" + NOT_A_CHECKER, NOT_A_CHECKER, "CREATE");
        // "_" is a LIKE wildcard: an unescaped '%_CHECKER' would also match this code
        insertPermission(990_105L, "portfolio", "CREATE_" + LIKE_WILDCARD + "XCHECKER", LIKE_WILDCARD, "CREATE");
        insertPermission(990_106L, "portfolio", "READ_" + READ_ONLY, READ_ONLY, "READ");
    }

    private void insertPermission(final long id, final String grouping, final String code, final String entityName,
            final String actionName) {
        queryFactory.insert(mPermission).set(mPermission.id, id).set(mPermission.grouping, grouping).set(mPermission.code, code)
                .set(mPermission.entityName, entityName).set(mPermission.actionName, actionName).set(mPermission.canMakerChecker, true)
                .execute();
    }
}
