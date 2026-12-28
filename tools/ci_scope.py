"""Select maintained CI coverage for known change boundaries.

Unknown or shared changes retain the full suite. Onboarding changes keep their
complete journey tests and the existing authority, registry, API and access
contracts. Workflow-only changes exercise the workflow and selector themselves.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

CI_FILES = {'.github/workflows/tests.yml', 'README.md', 'tools/ci_scope.py', 'tools/ci_guest_owner.py',
            'tests/test_ci_scope.py', 'tests/test_ci_workflow.py'}
# Closed documentation pages with no generated/runtime consumer. Unknown docs stay full.
RUNBOOK_DOCS = {'docs/runbooks/native-codex-supervision.md', 'docs/runbooks/native-host-relocation.md', 'docs/runbooks/same-being-integration.md',
    'docs/runbooks/tribu-sdk-successor.md', 'docs/design/shared-home-styles.md',
    'README.md', 'RESUME.md', 'docs/PLAN.md', 'docs/design/matrix-convergence.md',
    'docs/design/onboarding-jobs.md', 'docs/design/provisioning-flow.md', 'docs/design/admission-continuation.md',
    'docs/design/tribe-agent-profile-and-volumes.md', 'docs/runbooks/host-restart-drill.md',
    'docs/runbooks/image-update-rolling-refresh.md', 'docs/runbooks/m1-incus-foundation.md',
    'docs/runbooks/release-candidate-freeze.md', 'docs/operations/children-admission.md',
    'docs/operations/children-daily-observation.md'}
CONTEXT_COPY_FILES = {'clusterctl/onboarding_guest.py', 'clusterctl/onboarding_host.py',
                      'tests/test_onboarding_guest.py', 'tests/test_onboarding_host.py'}
CONTEXT_COPY_TESTS = ('tests/test_onboarding_guest.py', 'tests/test_onboarding_host.py',
    'tests/test_onboarding_input.py', 'tests/test_onboarding_release.py', 'tests/test_onboarding_sdk.py',
    'tests/test_onboarding.py', 'tests/test_onboarding_worker_install.py', 'tests/test_onboarding_progress.py',
    'tests/test_onboarding_host_ownership.py', 'tests/test_onboarding_consent.py',
    'tests/test_onboarding_intake.py', 'tests/test_auth.py', 'tests/test_clusterd.py',
    'tests/test_production_fences.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
UPLOAD_FILES = {'clusterctl/being_seed.py', 'clusterd/seed_handlers.py',
    'clusterd/seed_ui.py', 'clusterd/routes.py', 'clusterd/server.py',
    'clusterd/handlers.py', 'clusterd/openapi.py', 'tests/test_being_seed.py',
    'tools/resume_seed_upload.py', 'clusterctl/cli.py', 'clusterctl/onboarding_intake.py',
    'clusterctl/onboarding_local_body.py', 'tests/test_onboarding_intake.py',
    'tests/test_onboarding_local_body.py'}
UPLOAD_TESTS = ('tests/test_being_seed.py', 'tests/test_onboarding_transfer.py',
    'tests/test_onboarding_input.py', 'tests/test_onboarding_intake.py',
    'tests/test_onboarding_local_body.py', 'tests/test_clusterd.py',
    'tests/test_auth.py', 'tests/test_human_approvals.py',
    'tests/test_onboarding_release.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
TELEGRAM_FILES = {'clusterctl/onboarding.py', 'clusterctl/onboarding_telegram.py',
    'clusterctl/onboarding_code_successor.py', 'clusterctl/onboarding_host.py',
    'tests/test_onboarding_code_successor.py', 'tests/test_onboarding_telegram.py'}
TELEGRAM_TESTS = ('tests/test_onboarding_telegram.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_onboarding.py', 'tests/test_onboarding_host.py', 'tests/test_onboarding_intake.py',
    'tests/test_onboarding_guest.py', 'tests/test_onboarding_release.py',
    'tests/test_onboarding_consent.py', 'tests/test_onboarding_host_ownership.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
NATIVE_SUPERVISOR_FILES = {'clusterctl/native_codex_supervisor.py',
    'tests/test_native_codex_supervisor.py', 'tests/test_onboarding_telegram.py',
    'docs/runbooks/native-codex-supervision.md'}
NATIVE_SUPERVISOR_TESTS = ('tests/test_native_codex_supervisor.py',
    'tests/test_onboarding_telegram.py','tests/test_ci_scope.py','tests/test_ci_workflow.py')
RUNTIME_HEALTH_FILES = {'clusterctl/onboarding_runtime_health.py',
    'clusterctl/onboarding_release.py','clusterctl/onboarding_code_successor.py',
    'clusterctl/onboarding_worker.py','clusterctl/onboarding_host.py',
    'clusterctl/onboarding_telegram.py','tools/build_onboarding_code.py',
    'tools/install_host_runtime_health.py','tools/install_onboarding_worker.py','tests/test_runtime_health_enrollment.py',
    'tests/test_onboarding_host_ownership.py','tests/test_onboarding_telegram.py',
    'docs/operations/hosted-runtime-health.md'}
RUNTIME_HEALTH_TESTS = ('tests/test_runtime_health_enrollment.py',
    'tests/test_onboarding.py','tests/test_onboarding_worker_install.py',
    'tests/test_onboarding_host.py','tests/test_onboarding_host_ownership.py',
    'tests/test_onboarding_progress.py','tests/test_onboarding_code_successor.py',
    'tests/test_onboarding_release.py','tests/test_onboarding_telegram.py',
    'tests/test_native_codex_supervisor.py','tests/test_auth.py',
    'tests/test_production_fences.py','tests/test_ci_scope.py','tests/test_ci_workflow.py')
ONBOARDING_FILES = {'clusterctl/being_seed.py', 'clusterctl/onboarding.py',
    'clusterd/seed_handlers.py', 'clusterd/seed_ui.py', 'scripts/being-seed',
    'tools/build_onboarding_code.py', 'tools/build_onboarding_sdk.py',
    'tools/configure_onboarding_account.py', 'tools/install_onboarding_worker.py',
    'tools/check_rc_types.py', 'docs/design/onboarding-jobs.md', 'tests/test_being_seed.py',
    'clusterctl/onboarding_peer_native.py', 'support/matrix-onboarding/PROVENANCE.json'}
ONBOARDING_CONTRACTS = ('tests/test_being_seed.py', 'tests/test_admission.py',
    'tests/test_production_fences.py', 'tests/test_embodiments.py',
    'tests/test_matrix_host.py', 'tests/test_matrix_host_process.py',
    'tests/test_matrix_v8_snapshot.py', 'tests/test_matrix_status.py',
    'tests/test_matrix_parity.py', 'tests/test_effect_truth.py',
    'tests/test_honest_read_models.py', 'tests/test_auth.py', 'tests/test_clusterd.py',
    'tests/test_operational_assets.py', 'tests/test_ci_workflow.py', 'tests/test_ci_scope.py')
APPROVAL_FILES = {'clusterctl/onboarding_approvals.py', 'tests/test_onboarding_approvals.py'}
APPROVAL_TESTS = ('tests/test_onboarding_approvals.py', 'tests/test_onboarding_consent.py',
    'tests/test_onboarding_intake.py', 'tests/test_onboarding_host.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
PORTAL_FILES = {'clusterctl/onboarding_local_body.py', 'tools/export_local_matrix_identity.py',
    'tools/expose_native_peer.py',
    'clusterd/seed_handlers.py', 'clusterd/seed_ui.py', 'clusterd/handlers.py',
    'clusterd/routes.py', 'clusterd/server.py', 'tests/test_being_seed.py',
    'tests/test_onboarding_local_body.py', 'tools/check_rc_types.py'}
PORTAL_TESTS = ('tests/test_onboarding_local_body.py', 'tests/test_being_seed.py',
    'tests/test_clusterd.py', 'tests/test_auth.py', 'tests/test_human_approvals.py',
    'tests/test_onboarding_consent.py', 'tests/test_onboarding_actions.py',
    'tests/test_onboarding_ingress.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
IDENTITY_EXPORT_FILES = {'tools/export_local_matrix_identity.py', 'clusterctl/onboarding_local_body.py',
    'clusterd/seed_handlers.py', 'clusterd/seed_ui.py', 'tests/test_onboarding_local_body.py',
    'tests/test_onboarding_existing.py'}
IDENTITY_EXPORT_TESTS = tuple(sorted(set(PORTAL_TESTS) | {
    'tests/test_onboarding_existing.py', 'tests/test_onboarding_peer.py',
    'tests/test_onboarding_target.py'}))
CONTINUATION_FILES = PORTAL_FILES | UPLOAD_FILES | {
    'tools/continue_seed_onboarding.py', 'tests/test_onboarding_continuation.py',
    'tests/test_onboarding_existing.py'}
CONTINUATION_TESTS = tuple(sorted(set(PORTAL_TESTS) | set(UPLOAD_TESTS) | {
    'tests/test_onboarding_continuation.py', 'tests/test_onboarding_existing.py'}))
EXPORT_FILES = {'clusterctl/being_seed.py', 'clusterd/seed_ui.py',
    'support/being-seed-tools/PROVENANCE.json', 'support/being-seed-tools/tools/export_being.py',
    'tests/test_being_seed.py'}
EXPORT_TESTS = (*PORTAL_TESTS, 'tests/test_onboarding_input.py',
                'tests/test_onboarding_release.py', 'tests/test_onboarding_guest.py')
ACCOUNT_FILES = {'clusterctl/onboarding_accounts.py', 'tests/test_onboarding_accounts.py'}
ACCOUNT_TESTS = ('tests/test_onboarding_accounts.py', 'tests/test_onboarding_shared_login.py',
    'tests/test_onboarding_provider.py', 'tests/test_onboarding_ingress.py',
    'tests/test_onboarding_consent.py', 'tests/test_onboarding_actions.py',
    'tests/test_onboarding_host_ownership.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
LOGIN_RECOVERY_FILES = {'tools/refresh_hosted_codex_login.py',
    'tests/test_hosted_codex_login_refresh.py', 'docs/operations/codex-provider-login.md',
    'tools/renew_shared_codex_login.py', 'tests/test_shared_codex_login_renewal.py'}
LOGIN_RECOVERY_TESTS = tuple(sorted(set(ACCOUNT_TESTS) |
    {'tests/test_hosted_codex_login_refresh.py', 'tests/test_shared_codex_login_renewal.py'}))
WELCOME_FILES = {'clusterctl/onboarding_welcome.py', 'clusterctl/onboarding_host.py',
                 'tests/test_onboarding_welcome.py', 'tools/check_rc_types.py'}
WELCOME_TESTS = ('tests/test_onboarding_welcome.py', 'tests/test_onboarding.py',
    'tests/test_onboarding_host.py', 'tests/test_onboarding_telegram.py',
    'tests/test_onboarding_consent.py', 'tests/test_onboarding_approvals.py',
    'tests/test_onboarding_intake.py', 'tests/test_onboarding_host_ownership.py',
    'tests/test_onboarding_guest.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
PEER_FILES = {'clusterctl/onboarding_peer_host.py', 'tests/test_onboarding_peer_host.py',
              'tests/test_onboarding_managed.py'}
PEER_TESTS = ('tests/test_onboarding_peer_host.py', 'tests/test_onboarding_source.py',
    'tests/test_onboarding_managed.py', 'tests/test_onboarding_host_ownership.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
PEER_TOOL_FILES = {'clusterctl/onboarding_peer.py', 'clusterctl/onboarding_peer_native.py',
    'clusterctl/onboarding_source.py',
    'support/matrix-onboarding/PROVENANCE.json', 'tools/export_local_matrix_identity.py',
    'tests/test_onboarding_source.py', 'docs/design/onboarding-jobs.md'}
PEER_TOOL_TESTS = (*PEER_TESTS, 'tests/test_onboarding_peer.py',
    'tests/test_onboarding_local_body.py', 'tests/test_onboarding_code_successor.py')
OWNER_CLIENT_FILES = {'clusterctl/onboarding_owner_client.py', 'clusterctl/onboarding_foundation_native.py',
                      'tests/test_onboarding_foundation_native.py', 'clusterctl/onboarding_host.py',
                      'clusterctl/onboarding_chat_native.py', 'tools/build_onboarding_code.py',
                      'support/matrix-agent-chat/TOOLING-PROVENANCE.json',
                      'tests/test_onboarding_owner_client.py', 'tools/check_rc_types.py',
                      'support/matrix-agent-chat/install_agent_chat.py', 'support/matrix-agent-chat/PROVENANCE.json'}
OWNER_CLIENT_TESTS = (*WELCOME_TESTS, *PEER_TESTS, 'tests/test_onboarding_owner_client.py',
                      'tests/test_onboarding_foundation_native.py',
                      'tests/test_onboarding_release.py',
                      'tests/test_onboarding_target.py', 'tests/test_onboarding_runtime.py',
                      'tests/test_onboarding_sdk.py', 'tests/test_onboarding_peer.py')
HOSTED_CHECK_FILES = PORTAL_FILES | {'clusterctl/onboarding_acceptance.py',
    'clusterctl/onboarding.py', 'clusterctl/onboarding_host.py', 'clusterctl/cli.py',
    'tests/test_onboarding_acceptance.py', 'tests/test_being_seed.py'}
HOSTED_CHECK_TESTS = (*PORTAL_TESTS, 'tests/test_onboarding_acceptance.py',
    'tests/test_onboarding.py', 'tests/test_onboarding_host.py',
    'tests/test_onboarding_owner_client.py', 'tests/test_onboarding_worker_install.py',
    'tests/test_onboarding_progress.py', 'tests/test_onboarding_host_ownership.py')
NEW_SEED_FILES = CONTEXT_COPY_FILES | {'clusterctl/onboarding_input.py',
    'clusterctl/onboarding_intake.py', 'clusterctl/onboarding_acceptance.py',
    'tests/test_onboarding_new.py', 'tests/test_onboarding_input.py',
    'tests/test_onboarding_intake.py', 'tests/test_onboarding_acceptance.py'}
NEW_SEED_TESTS = tuple(sorted(set(CONTEXT_COPY_TESTS) | set(HOSTED_CHECK_TESTS) | {
    'tests/test_onboarding_new.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_onboarding_custody.py', 'tests/test_onboarding_approvals.py'}))
BROWSER_FILES = {'clusterctl/browser.py', 'clusterctl/onboarding_browser.py',
    'clusterctl/onboarding_host.py', 'clusterctl/onboarding.py',
    'clusterctl/onboarding_acceptance.py', 'tests/test_onboarding_browser.py',
    'tests/test_onboarding_host.py', 'tests/test_onboarding_acceptance.py',
    'tests/test_being_seed.py'}
BROWSER_TESTS = tuple(sorted(set(CONTEXT_COPY_TESTS) | set(HOSTED_CHECK_TESTS) | {
    'tests/test_onboarding_browser.py', 'tests/test_being_seed.py'}))

TRANSFER_FILES = HOSTED_CHECK_FILES | EXPORT_FILES | {
    'clusterctl/onboarding_transfer.py', 'clusterctl/onboarding_input.py', 'clusterctl/onboarding_release.py',
    'tests/test_onboarding_transfer.py', 'tests/test_onboarding_release.py',
    'support/being-seed-tools/tools/receive_being.py',
    'support/being-seed-tools/tools/protected_being.py',
    'tools/build_onboarding_code.py'}
TRANSFER_TESTS = tuple(sorted(set(HOSTED_CHECK_TESTS) | set(EXPORT_TESTS) | {
    'tests/test_onboarding_transfer.py', 'tests/test_onboarding_intake.py',
    'tests/test_onboarding_code_successor.py'}))

ENROLLMENT_FILES = PORTAL_FILES | OWNER_CLIENT_FILES | PEER_FILES | {
    'clusterctl/onboarding_existing.py', 'clusterctl/onboarding_enrollment.py',
    'clusterctl/onboarding_enrollment_root.py', 'clusterctl/onboarding_target.py',
    'clusterctl/onboarding_managed.py', 'tools/build_onboarding_code.py',
    'tests/test_onboarding_existing.py', 'tests/test_onboarding_managed.py',
    'tests/test_onboarding_code_successor.py',
    'docs/design/onboarding-jobs.md'}
ENROLLMENT_TESTS = tuple(sorted(set(PORTAL_TESTS) | {
    'tests/test_onboarding_existing.py', 'tests/test_onboarding_admission.py',
    'tests/test_onboarding_release.py', 'tests/test_onboarding_input.py',
    'tests/test_onboarding_progress.py', 'tests/test_onboarding.py',
    'tests/test_onboarding_host.py', 'tests/test_onboarding_host_ownership.py',
    'tests/test_onboarding_intake.py', 'tests/test_onboarding_approvals.py',
    'tests/test_onboarding_code_successor.py', 'tests/test_onboarding_sdk.py',
    'tests/test_onboarding_managed.py', 'tests/test_onboarding_peer_host.py',
    'tests/test_admission.py', 'tests/test_production_fences.py',
    'tests/test_embodiments.py',
    'tests/test_onboarding_target.py::test_receiving_target_runtime_retries_keep_keys_origin_and_receiving_writes',
    'tests/test_onboarding_target.py::test_receiving_credential_upgrade_keeps_origin_memory_and_runtime_reload',
    'tests/test_onboarding_target.py::test_native_credential_publication_recovers_each_lost_ack_without_new_identity',
    'tests/test_onboarding_target.py::test_credential_publication_refuses_running_writer_and_preserves_changed_runtime',
    'tests/test_onboarding_custody.py::test_existing_identity_and_wrong_or_missing_grant_create_no_keys',
    'tests/test_onboarding_credential.py::test_response_cannot_change_history_or_credential_and_expired_request_cannot_get_fresh_root_signature',
}))

INPUT_CACHE_FILES = {'clusterctl/onboarding_input.py', 'clusterctl/onboarding_host.py',
    'clusterctl/onboarding_worker.py', 'tests/test_onboarding_input.py',
    'docs/design/onboarding-jobs.md'}
INPUT_CACHE_TESTS = ('tests/test_onboarding_input.py', 'tests/test_onboarding_host.py',
    'tests/test_onboarding_host_ownership.py', 'tests/test_onboarding_guest.py',
    'tests/test_onboarding_release.py', 'tests/test_onboarding_progress.py',
    'tests/test_onboarding_worker_install.py', 'tests/test_onboarding_intake.py',
    'tests/test_onboarding.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')

SDK_FILES = {'requirements-weave.txt', 'RESUME.md', 'clusterctl/onboarding_sdk.py',
    'clusterctl/onboarding_chat_native.py', 'support/matrix-agent-chat/TOOLING-PROVENANCE.json',
    'clusterctl/matrix_host.py', 'clusterctl/onboarding_peer.py',
    'clusterctl/onboarding_peer_native.py', 'clusterctl/onboarding_owner_client.py',
    'support/matrix-onboarding/PROVENANCE.json',
    'support/matrix-agent-chat/install_agent_chat.py',
    'support/matrix-agent-chat/PROVENANCE.json', 'tests/test_clusterd.py',
    'tests/test_onboarding_peer.py',
    'clusterctl/onboarding_code_successor.py', 'tests/test_onboarding_code_successor.py',
    'tests/integration/test_recovery_rebirth_containers.py',
    'docs/runbooks/tribu-sdk-successor.md'}
SDK_TESTS = tuple(sorted(set(ONBOARDING_CONTRACTS) | {
    'tests/test_onboarding_sdk.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_onboarding_peer.py', 'tests/test_onboarding_source.py',
    'tests/test_onboarding_peer_host.py', 'tests/test_onboarding_managed.py',
    'tests/test_onboarding_owner_client.py', 'tests/test_onboarding_target.py',
    'tests/test_onboarding_runtime.py', 'tests/test_onboarding_service.py',
    'tests/test_onboarding_host.py', 'tests/test_onboarding_guest.py',
    'tests/test_onboarding_release.py', 'tests/test_onboarding_input.py',
    'tests/test_onboarding_admission.py', 'tests/test_onboarding_custody.py',
    'tests/test_onboarding_credential.py'}))


SDK_BOOTSTRAP_FILES = {'clusterctl/onboarding_sdk.py', 'tests/test_onboarding_sdk.py',
                       'docs/runbooks/tribu-sdk-successor.md'}
SDK_BOOTSTRAP_TESTS = ('tests/test_onboarding_sdk.py', 'tests/test_onboarding_code_successor.py',
                       'tests/test_onboarding_release.py', 'tests/test_ci_scope.py',
                       'tests/test_ci_workflow.py')


UPDATE_INTENT_FILES = {'clusterctl/onboarding_code_successor.py',
                       'tests/test_receiving_update_journal.py',
                       'docs/runbooks/tribu-sdk-successor.md'}
UPDATE_INTENT_TESTS = ('tests/test_receiving_update_journal.py', 'tests/test_operation_journal.py',
                       'tests/test_onboarding_code_successor.py', 'tests/test_onboarding_sdk.py',
                       'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')

UPDATE_PREFLIGHT_FILES = {'clusterctl/onboarding_receiving_update.py', 'clusterctl/onboarding_sdk.py',
    'tests/test_receiving_update_preflight.py', 'docs/runbooks/tribu-sdk-successor.md',
    'tools/check_rc_types.py',
    'tests/fixtures/receiving_reader/canonical.py',
    'tests/fixtures/receiving_reader/release_compatibility.py',
    'tests/fixtures/receiving_reader/PROVENANCE.json'}
UPDATE_PREFLIGHT_TESTS = ('tests/test_receiving_update_preflight.py', 'tests/test_onboarding_sdk.py',
    'tests/test_onboarding_code_successor.py', 'tests/test_onboarding_release.py',
    'tests/test_receiving_update_journal.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')

UPDATE_SELECTION_FILES = {'clusterctl/onboarding_code_successor.py', 'clusterctl/onboarding_host.py',
    'clusterctl/onboarding_runtime.py', 'clusterctl/onboarding_sdk.py', 'clusterctl/onboarding_service.py',
    'clusterctl/onboarding_source.py', 'clusterctl/onboarding_target.py',
    'tests/test_onboarding_code_successor.py', 'tests/test_receiving_update_selection.py',
    'tests/test_onboarding_managed.py', 'docs/runbooks/tribu-sdk-successor.md'}
UPDATE_SELECTION_TESTS = ('tests/test_receiving_update_selection.py', 'tests/test_receiving_update_preflight.py',
    'tests/test_onboarding_sdk.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_onboarding_runtime.py', 'tests/test_onboarding_service.py', 'tests/test_onboarding_source.py',
    'tests/test_onboarding_host.py', 'tests/test_onboarding_peer_host.py', 'tests/test_onboarding_managed.py',
    'tests/test_onboarding_group.py', 'tests/test_onboarding_release.py', 'tests/test_receiving_update_journal.py',
    'tests/test_onboarding_target.py::test_receiving_target_runtime_retries_keep_keys_origin_and_receiving_writes',
    'tests/test_onboarding_target.py::test_receiving_credential_upgrade_keeps_origin_memory_and_runtime_reload',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')

HOST_SELECTION_FILES = {'clusterctl/onboarding.py', 'clusterctl/onboarding_host.py',
    'clusterctl/onboarding_worker.py', 'clusterctl/onboarding_receiving_update.py',
    'clusterctl/onboarding_homes.py',
    'clusterctl/operation_journal.py', 'tests/test_receiving_host_selection.py',
    'tests/test_onboarding_homes.py',
    'tests/test_clusterctl.py',
    'docs/runbooks/tribu-sdk-successor.md'}
HOST_SELECTION_TESTS = ('tests/test_receiving_host_selection.py',
    'tests/test_receiving_update_journal.py', 'tests/test_operation_journal.py',
    'tests/test_onboarding.py', 'tests/test_onboarding_host.py',
    'tests/test_onboarding_host_ownership.py', 'tests/test_onboarding_progress.py',
    'tests/test_onboarding_homes.py', 'tests/test_onboarding_worker_install.py',
    'tests/test_home_worker_successor.py', 'tests/test_onboarding_new.py',
    'tests/test_onboarding_consent.py', 'tests/test_onboarding_intake.py',
    'tests/test_onboarding_code_successor.py', 'tests/test_receiving_update_preflight.py',
    'tests/test_onboarding_managed.py', 'tests/test_clusterctl.py', 'tests/test_transfer.py',
    'tests/test_rebirth.py', 'tests/test_recovery_rebirth.py', 'tests/test_volume_relocation.py',
    'tests/test_clusterd.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')


GROUP_FILES = {'tests/test_onboarding_group.py',
    'clusterctl/onboarding_acceptance.py', 'clusterctl/onboarding_target.py',
    'clusterctl/onboarding_host.py',
    'clusterctl/onboarding_peer_host.py', 'clusterctl/onboarding_source.py',
    'clusterctl/onboarding_runtime.py', 'tools/managed_peer_plan.py',
    'tests/test_onboarding_peer_host.py', 'AGENTS.md', 'RESUME.md',
    'docs/design/onboarding-jobs.md'} | SDK_FILES
GROUP_TESTS = ('tests/test_onboarding_group.py', 'tests/test_onboarding_acceptance.py',
    'tests/test_onboarding_host.py',
    'tests/test_onboarding_sdk.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_onboarding_source.py', 'tests/test_onboarding_peer_host.py',
    'tests/test_onboarding_owner_client.py', 'tests/test_onboarding_runtime.py',
    'tests/test_matrix_host.py', 'tests/test_matrix_status.py',
    'tests/test_onboarding_peer.py::test_actual_native_peer_accept_keeps_credential_receipt_and_receiving_writes',
    'tests/test_onboarding_target.py', 'tests/test_onboarding_credential.py',
    'tests/test_admission.py', 'tests/test_production_fences.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')


RECEIVING_RUNTIME_FILES = {'clusterctl/onboarding_peer.py', 'clusterctl/onboarding_runtime.py',
    'tests/test_onboarding_peer.py', 'tests/test_onboarding_runtime.py'}

OWNER_CONTROL_FILES = {'clusterctl/onboarding_owner_control.py',
    'tests/test_onboarding_owner_control.py', 'tools/check_rc_types.py'}
OWNER_CONTROL_TESTS = ('tests/test_onboarding_owner_control.py',
    'tests/test_receiving_cohort_control.py', 'tests/test_receiving_process_observation.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')

# Routine receiving maintenance composes controllers without changing SDK,
# authority, custody or the native model. Unknown deltas retain wider coverage.
MAINTENANCE_FILES = {'tests/test_current_reader_refresh.py', 'clusterctl/receiving_maintenance.py', 'tests/test_receiving_maintenance.py',
    'clusterctl/native_body.py', 'tests/test_native_body.py',
    'clusterctl/onboarding_worker.py', 'tests/test_onboarding_progress.py',
    'clusterctl/receiving_worker.py', 'tests/test_receiving_worker.py',
    'clusterctl/onboarding_membership_maintenance.py', 'tests/test_onboarding_membership_maintenance.py',
    'tests/membership_guard_fixture.py',
    'clusterctl/onboarding_membership_scope.py', 'tests/test_onboarding_membership_scope.py',
    'clusterctl/onboarding_receive_specification.py', 'tests/test_onboarding_receive_specification.py',
    'tests/test_onboarding_receive_publication.py', 'clusterctl/onboarding_receive_keys.py', 'tests/test_onboarding_receive_keys.py',
    'clusterctl/onboarding_receive_flow.py', 'tests/test_onboarding_receive_flow.py',
    'tools/build_receiving_maintenance.py', 'tools/check_rc_types.py',
    'clusterctl/onboarding_owner_control.py', 'tests/test_onboarding_owner_control.py', 'tests/test_receiving_cohort_control.py',
    'clusterctl/onboarding_owner_client.py', 'tests/test_onboarding_owner_client.py',
    'clusterctl/onboarding_receiving_update.py', 'tests/test_guest_bootstrap_controller.py'}
MAINTENANCE_TESTS = ('tests/test_onboarding_receive_flow.py', 'tests/test_onboarding_receive_keys.py', 'tests/test_onboarding_receive_publication.py', 'tests/test_onboarding_receive_specification.py', 'tests/test_onboarding_membership_scope.py', 'tests/test_onboarding_membership_maintenance.py', 'tests/test_current_reader_refresh.py', 'tests/test_native_body.py', 'tests/test_receiving_worker.py', 'tests/test_receiving_maintenance.py', 'tests/test_onboarding_owner_control.py',
    'tests/test_onboarding_progress.py', 'tests/test_onboarding_worker_install.py',
    'tests/test_source_bootstrap.py', 'tests/test_source_owner_adapter.py',
    'tests/test_guest_bootstrap_controller.py', 'tests/test_receiving_cohort_control.py',
    'tests/test_receiving_host_selection.py', 'tests/test_receiving_update_journal.py',
    'tests/test_receiving_process_observation.py', 'tests/test_onboarding_owner_client.py',
    'tests/test_onboarding_host.py', 'tests/test_onboarding_host_ownership.py',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')

NATIVE_RECEIVING_FILES = {'clusterctl/native_body.py', 'tests/test_native_body.py',
    'clusterctl/vm_body.py', 'tests/test_vm_body.py',
    'tests/test_receiving_cohort_control.py',
    'clusterctl/onboarding_host.py', 'tests/test_onboarding_host.py',
    'clusterctl/onboarding_owner_client.py', 'tests/test_onboarding_owner_client.py',
    'clusterctl/onboarding_worker.py', 'tests/test_onboarding_progress.py',
    'clusterctl/receiving_maintenance.py', 'tests/test_receiving_maintenance.py',
    'tools/build_receiving_maintenance.py', 'tools/check_rc_types.py'}
NATIVE_RECEIVING_TESTS = tuple(dict.fromkeys((*MAINTENANCE_TESTS,
    'tests/test_onboarding.py', 'tests/test_onboarding_managed.py',
    'tests/test_onboarding_code_successor.py', 'tests/test_onboarding_release.py',
    'tests/test_vm_body.py', 'tests/test_operational_assets.py')))


LOADED_STARTUP_FILES = {'RESUME.md', 'clusterctl/onboarding_sdk.py', 'clusterctl/onboarding_target.py',
    'clusterctl/onboarding_code_successor.py',
    'clusterctl/onboarding_service.py', 'tests/test_source_bootstrap.py',
    'clusterctl/onboarding_runtime.py', 'clusterctl/onboarding_source.py', 'clusterctl/owner_process.py',
    'clusterctl/onboarding_receiving_update.py', 'tests/test_receiving_cohort_control.py',
    'tests/test_receiving_host_selection.py', 'tests/test_receiving_update_journal.py',
    'tests/test_onboarding_sdk.py', 'tests/test_onboarding_target.py', 'tests/test_onboarding_runtime.py',
    'tests/test_onboarding_code_successor.py',
    'tests/test_onboarding_source.py', 'tests/test_onboarding_group_authorities.py',
    'docs/design/onboarding-jobs.md', 'tests/test_receiving_process_observation.py',
    'tests/test_source_owner_adapter.py',
    'tests/test_receiving_update_preflight.py', 'tests/test_receiving_update_selection.py',
    'tests/test_onboarding_service.py', 'clusterctl/onboarding_peer.py',
    'tests/test_onboarding_peer.py', 'tests/test_guest_service_bootstrap.py', 'tests/test_guest_owner_bootstrap.py',
    'tests/test_guest_bootstrap_controller.py', 'docs/runbooks/tribu-sdk-successor.md',
    'tests/fixtures/receiving_reader/canonical.py',
    'tests/fixtures/receiving_reader/release_compatibility.py',
    'tests/fixtures/receiving_reader/PROVENANCE.json'}
LOADED_STARTUP_TESTS = ('tests/test_onboarding_sdk.py', 'tests/test_onboarding_code_successor.py',
    'tests/test_source_bootstrap.py',
    'tests/test_receiving_cohort_control.py', 'tests/test_receiving_host_selection.py',
    'tests/test_receiving_update_journal.py',
    'tests/test_receiving_update_selection.py', 'tests/test_receiving_update_preflight.py',
    'tests/test_onboarding_source.py', 'tests/test_onboarding_group_authorities.py',
    'tests/test_onboarding_runtime.py', 'tests/test_onboarding_service.py',
    'tests/test_source_owner_adapter.py',
    'tests/test_receiving_process_observation.py', 'tests/test_onboarding_group.py',
    'tests/test_onboarding_target.py', 'tests/test_onboarding_admission.py',
    'tests/test_onboarding_peer.py', 'tests/test_guest_service_bootstrap.py', 'tests/test_guest_owner_bootstrap.py',
    'tests/test_guest_bootstrap_controller.py',
    'tests/test_matrix_host_process.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')


HOME_FILES = {'clusterctl/homes/fleet.py', 'clusterctl/homes/fleet_reader.py', 'clusterctl/homes/observability.py',
    'clusterctl/homes/usage.py', 'clusterctl/homes/usage_probe.py', 'tests/test_home_usage.py',
    'docs/runbooks/cluster-home-dashboard.md',
    'clusterctl/homes/assets/cluster.html', 'clusterctl/homes/assets/cluster.js', 'clusterctl/homes/assets/cluster.css',
    'tests/test_home_fleet.py', 'tests/test_home_fleet_reader.py', 'tests/test_home_observability.py',
    'deploy/fleet-reader/cluster-fleet-reader.socket', 'deploy/fleet-reader/cluster-fleet-reader@.service',
'clusterctl/homes/applications.py', 'clusterctl/homes/__init__.py', 'clusterctl/homes/policy.py',
    'clusterctl/homes/launcher.py', 'clusterctl/homes/launcher/index.html',
    'clusterctl/homes/launcher/launcher.js', 'clusterctl/homes/launcher/launcher.css',
    'clusterctl/homes/launcher/launch.js', 'tests/js/miniapp-launch.cjs',
    'tests/test_home_launcher.py', 'docs/design/miniapps-launcher.md',
    'clusterctl/homes/sessions.py', 'clusterctl/homes/authority.py',
    'clusterctl/homes/registry.py', 'clusterctl/homes/service.py',
    'clusterctl/homes/wsgi.py', 'tests/test_home_wsgi.py',
    'clusterctl/homes/passkeys.py', 'clusterctl/homes/assets/passkeys.js',
    'clusterctl/homes/styles.py', 'tests/test_home_styles.py',
    'clusterctl/homes/homemaker.py', 'tests/test_home_homemaker.py',
    'tools/qualify_homemaker_browser.py',
    'tools/qualify_home_style_owner.py',
    'clusterctl/homes/assets/home-style.js', 'clusterctl/homes/assets/artifact-style.js',
    'clusterctl/homes/assets/work-live-review.js', 'tests/test_home_live_review.py',
    'clusterctl/homes/review_notes.py', 'clusterctl/homes/assets/work-annotations.js',
    'clusterctl/homes/assets/work-annotations.css', 'tests/test_home_review_notes.py',
    'clusterctl/homes/assets/work-view.js',
    'tests/js/home-related-work.cjs',
    'docs/runbooks/home-live-review-navigation.md',
    'clusterctl/homes/assets/home-miniapp-login.js',
    'docs/design/shared-home-styles.md', 'tests/js/home-style-client.cjs',
    'clusterctl/homes/login.py', 'clusterctl/homes/assets/login.js',
    'requirements-home-login.txt', 'tests/test_home_login.py', 'docs/design/home-shared-login.md',
    'tools/qualify_home_login_browser.py',
    'clusterctl/homes/assets/access-client.js', 'tests/test_home_client.py',
    'tests/js/home-access-client.cjs', 'docs/design/home-browser-client.md',
    'clusterctl/homes/examples/library/index.html',
    'clusterctl/homes/examples/library/client.js', 'clusterctl/homes/examples/library/style.css',
    'requirements-homes.txt', 'tests/test_home_passkeys.py',
    'clusterctl/homes/host.py', 'clusterctl/homes/provision.py',
    'clusterctl/homes/assets/home.css', 'docs/design/artifact-homes.md',
    'clusterd/assets/fonts/space-grotesk-latin.woff2',
    'clusterd/assets/fonts/OFL.txt', 'clusterd/assets/fonts/PROVENANCE.json',
    'tests/test_home_access.py', 'tests/test_home_gateway.py', 'tests/test_home_host.py',
    'tests/test_home_owner_authority.py', 'tests/test_home_web_identities.py'}
HOME_TESTS = ('tests/test_home_usage.py', 'tests/test_home_fleet.py', 'tests/test_home_fleet_reader.py', 'tests/test_home_observability.py', 'tests/test_home_web_identities.py', 'tests/test_home_wsgi.py', 'tests/test_home_owner_authority.py', 'tests/test_home_launcher.py', 'tests/test_home_access.py', 'tests/test_home_gateway.py', 'tests/test_home_host.py',
              'tests/test_home_passkeys.py', 'tests/test_home_client.py', 'tests/test_home_styles.py', 'tests/test_home_login.py', 'tests/test_home_homemaker.py',
              'tests/test_home_live_review.py', 'tests/test_home_review_notes.py', 'tests/test_auth.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')


HOME_PROVISION_FILES = HOME_FILES | {'clusterctl/onboarding_homes.py', 'clusterctl/onboarding_worker.py',
    'tools/install_onboarding_worker.py', 'tests/test_onboarding_homes.py',
    'clusterctl/onboarding_companion_homes.py', 'tests/test_onboarding_companion_homes.py',
    'docs/design/onboarding-jobs.md'}
HOME_PROVISION_TESTS = HOME_TESTS + ('tests/test_onboarding_homes.py', 'tests/test_onboarding.py',
    'tests/test_onboarding_progress.py', 'tests/test_onboarding_worker_install.py',
    'tests/test_onboarding_host_ownership.py', 'tests/test_operational_assets.py',
    'tests/test_onboarding_companion_homes.py', 'tests/test_onboarding_conversation.py',
    'tests/test_onboarding_conversation_routes.py', 'tests/test_onboarding_consent.py',
    'tests/test_onboarding_release.py', 'tests/test_production_fences.py')

HOME_WORKER_FILES = {'clusterctl/onboarding_host.py', 'tests/test_onboarding_host.py',
    'tools/build_home_worker_successor.py', 'tests/test_home_worker_successor.py',
    'clusterctl/onboarding_worker.py', 'clusterctl/onboarding_homes.py',
    'clusterctl/homes/service.py', 'tests/test_onboarding_homes.py',
    'docs/design/artifact-homes.md'}
HOME_WORKER_TESTS = ('tests/test_home_worker_successor.py', 'tests/test_onboarding_host.py',
    'tests/test_onboarding_telegram.py', 'tests/test_onboarding_host_ownership.py',
    'tests/test_onboarding_homes.py', 'tests/test_onboarding_worker_install.py',
    'tests/test_operational_assets.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py',
    'tests/test_home_gateway.py', 'tests/test_home_access.py')


COMPANION_COMMAND_FILES = {'clusterctl/onboarding_worker.py',
    'tests/test_onboarding.py', 'tests/test_onboarding_companion_homes.py',
    'tests/test_onboarding_conversation.py', 'tests/test_onboarding_worker_install.py'}
COMPANION_COMMAND_TESTS = tuple(sorted(set(CONTEXT_COPY_TESTS) | set(RUNTIME_HEALTH_TESTS)
    | set(ONBOARDING_CONTRACTS) | {'tests/test_onboarding_companion_homes.py',
    'tests/test_onboarding_conversation.py', 'tests/test_onboarding_conversation_bundle.py',
    'tests/test_onboarding_homes.py', 'tests/test_onboarding_group_coordinator.py',
    'tests/test_onboarding_group_finisher.py', 'tests/test_home_access.py',
    'tests/test_home_gateway.py'}))


def companion_entry_only(root: Path, base: str) -> bool:
    """Keep worker execution/supervision unchanged for CLI-only preparation.

    Compare syntax rather than pinning a particular patch or source generation.
    Missing history or any other changed definition keeps existing wider CI.
    """
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        return False
    name = 'clusterctl/onboarding_worker.py'
    try:
        previous = subprocess.run(['git', 'show', base+':'+name], cwd=root,
            capture_output=True, timeout=10, check=False)
        if previous.returncode:
            return False
        before = ast.parse(previous.stdout)
        after = ast.parse((root/name).read_bytes())
        for tree in (before, after):
            entries = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == 'main']
            if len(entries) != 1:
                return False
            # Imports, arguments, decorators and every other definition remain
            # part of the comparison. Only the existing CLI body may differ.
            entries[0].body = [ast.Pass()]
        return ast.dump(before, include_attributes=False) == ast.dump(after, include_attributes=False)
    except (OSError, SyntaxError, ValueError, subprocess.TimeoutExpired):
        return False


def remote_incus_source_only(root: Path, base: str) -> bool:
    """Exact host-carrier/publication projection; future deltas retain full CI.

    The native SDK, owner commands, admission reducers and wire contract are
    unchanged. Keep their prior qualification and exercise every affected host,
    managed-holder, process, journal, worker and transport consumer instead.
    """
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        return False
    pairs = {'clusterctl/onboarding_host.py': ('4f676b7793046c2cd825465693fc7bdd83052b9e5b10a731edc4c3080a1dbfd9', '0e5417b940e1c1643d4200f2fd1dac24142bbbf2088aaab620d137279bd28dfa'), 'clusterctl/onboarding_managed.py': ('1cee6ba681aa5ba6ed74fcd1f3f713694ffb32f7ff80d6991a9c6d7fd4a1c980', 'bc965fe0b490ac4f1594835db63720a054b503cba3c8607572a2f5e3ab25412c'), 'clusterctl/vm_body.py': ('d3092b62dde2b47c34ee04d22610cd1e4bdd20660e62aa67c585d52e108c0fa1', '8127fa6a479cec936ac9e5e176c53ccb75d8afbd9a61d0dc9d2b29de7197c19a')}
    for name, (expected_before, expected_after) in pairs.items():
        previous = subprocess.run(['git', 'show', base + ':' + name], cwd=root,
            capture_output=True, check=False)
        try:
            current = (root / name).read_bytes()
        except OSError:
            return False
        if (previous.returncode or hashlib.sha256(previous.stdout).hexdigest() != expected_before
                or hashlib.sha256(current).hexdigest() != expected_after):
            return False
    return True


def native_profile_host_only(root: Path, base: str) -> bool:
    """Recognize only the native service-profile flag at its existing call site."""
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        return False
    name = 'clusterctl/onboarding_host.py'
    previous = subprocess.run(['git', 'show', base + ':' + name], cwd=root,
                              capture_output=True, check=False)
    if previous.returncode:
        return False
    try:
        current = (root / name).read_bytes()
    except OSError:
        return False
    anchor = b"            '--plan', '/home/agent/.onboarding-input/plan.json']\n"
    addition = (b"        if self.native_body(plan) is not None:\n"
                b"            arguments.append('--native-host')\n")
    return (previous.stdout.count(anchor) == 1
            and previous.stdout.replace(anchor, anchor + addition, 1) == current)


def host_observation_only(root: Path, base: str) -> bool:
    """Recognize exact qualified host receiving changes, never a filename.

    A host filename alone cannot narrow provisioning/access qualification.
    The initial one-literal metadata fix is compared against its actual base.
    The candidate/deadline increment is an exact whole-file hash pair: all
    default paths are retained and qualified by the host/peer regression set.
    Any other byte change keeps its broader profile, including future edits.
    """
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        return False
    name='clusterctl/onboarding_host.py'
    before=subprocess.run(['git','show',base+':'+name],cwd=root,capture_output=True,check=False)
    if before.returncode:
        return False
    try:
        original=before.stdout
        current=(root/name).read_bytes()
    except OSError:
        return False
    old=b'set(value) != {"phase", "request", "receipt"}'
    new=b"set(value) - {'group', 'receiving_controller'} != {\"phase\", \"request\", \"receipt\"}"
    if original.count(old)==1 and original.replace(old,new,1)==current:
        return True
    # This observer opt-in changes no provisioning, custody, mounts or service
    # code. Prove the exact additive transformation instead of pinning another
    # pair of whole-file hashes for each unrelated main merge.
    observer_additions = (
        b'                     current_native: bool = False,\n',
        b"        if current_native and (action != 'admitted-running' or not require_loaded\n"
        b"                or candidate is None or observation_timeout_seconds is None):\n"
        b"            raise OnboardingError('qualified_onboarding_target_observer_required')\n",
        b"        if current_native:\n            arguments += ['--current-native']\n",
    )
    stripped = current
    for addition in observer_additions:
        if stripped.count(addition) != 1:
            break
        stripped = stripped.replace(addition, b'', 1)
    else:
        if stripped == original:
            return True
    if (hashlib.sha256(original).hexdigest(), hashlib.sha256(current).hexdigest()) == (
        'cf3878966677401d094410595541f3f5395b0964d28910057299443c9b86a1a5',
        'cc1e19f193e69cc67c08d121243067813f6ae6b56bbbb358cf5888be2909c216'):
        # Extend the existing prepared-SDK entry to the three bootstrap verbs.
        return True
    if (hashlib.sha256(original).hexdigest(), hashlib.sha256(current).hexdigest()) == (
        'cc1e19f193e69cc67c08d121243067813f6ae6b56bbbb358cf5888be2909c216',
        'afb3f1f78e151f6cdb078903bb8856d401172dc5f677dba05908cca7b6051732'):
        # Explicit managed-start recovery uses a separately qualified Root helper.
        # Keep every loaded-startup and host route/access contract below.
        return True
    return (hashlib.sha256(original).hexdigest() in {
        '742fb3e396d4619369152cde4c3811c22df18504e504d7012e99c99772040c59',
        '8b0a728465958acb8da5ae0d212fd69c3b548a07f9f9d677e66ec3146b3780d2'}
        and hashlib.sha256(current).hexdigest() in {
        '0ec24cc2096f5b88b498d1e49578810404c2248b0a8309d027c30d28d5f2daee',
        'b33a3bdb9929088a7eb6e9226e871131195830ba1b4b5a4419adcbe6afcb8397',
        'c065e236c07f0af2a2b580be88730ad06b204e2e23b827449759184ec52e4aa6',
        '45bb1547863ee1dfcbcdeac970a7a217a792e8755a52df9b63ffed152819c32c'})



# Exact reviewed shared-helper deltas preserve unrelated behavior. Unknown bytes
# retain full qualification; a filename or a passing narrower run is not enough.
RECEIVING_SUPPORT_HASHES = {
    'clusterctl/being_seed.py': (
        '9abf29b0948a0bafc3d9ba89e761a0993f45d8b6e9d9a84749abed120356fc14',
        'f3086cd0f148d9b89b7ff6c36d39d7ecd08d57d0f5af4495a29126649107b9f4'),
    'clusterctl/onboarding.py': (
        '22502def8f11549d6b0be262e131dadd95c2de9d897e295e2cfe5eb40e4b1e99',
        'ba6c5eab4ea1c4397dff2e8cec2e47480800d142a8c2846db0d7c7a23a3bdc91'),
    'tests/integration/test_recovery_rebirth_containers.py': (
        'ea7100770ed295650a4c0a9ebf614e6df30d3d108fd91086de162b6e318fe282',
        '85e2328f47736372ef2d71067dd390d240978a592aaf5fdca42f9ff33fdcab43'),
}


ADMISSION_EXECUTION_HASHES = {
    'clusterctl/onboarding_group_admission.py': (
        '85eae49047b5615921ab7ca4a7e577f2622a2ebc3faef41bc0317be9bcff9d40',
        '46747efdf8f0fdd8d6b6346505f4a62de52da826972616c88dea5599ef702dae'),
    'clusterctl/onboarding_group_coordinator.py': (
        '46d3d178394dc4bfd7c952055c7a778b394e103c7ff9be63b514895b1883e5cd',
        'df9e268b84a017100b4755ae2140dfb472f68e3cff6b66b2541ebee08bf4a2e0'),
    'clusterctl/onboarding_group_recovery.py': (
        'd7bf441a0245c29314217c0ca06dff7f19914f57d901fb8491c536e04a735ede',
        'd8d31d8b5cebe452b4e5d64ba523e4c2e8456f74d402d1bbfaeb6152a3ecd9b4'),
    'clusterctl/onboarding_group_session.py': (
        'e3f27c6db5f406dc123ed688783fb831d47b8581eb55302e5cb5290920d2616d',
        'a59436e827825ea0ae05d88fdaffc535df7be237b165e02830dde61d530df574'),
    'clusterctl/onboarding_host.py': (
        '5bd8401f19d11b784f4b893df1f3c326fb3afb425286f9cea57745cba7ac3f30',
        '9c80e2cb4c5876b5d31b076f4baf944e1b005f1b0ce1331f8deef6748adcfc74'),
    'clusterctl/onboarding_service.py': (
        'ffb6dbe5c2ac189e425721bda61934e991e852e30f05d492fcf2289752351a0b',
        'c33adb00d772b00478a6782ed497d29180cd6b92bcc7bd9f925b4aeb8f2e744d'),
    'clusterctl/onboarding_managed.py': (
        '810f6fe3970cefbaa5663bc602365d800b94247d5c8779331b33bba982c8f445',
        '7e698449b8aae0b3509454cc79677027f29e104198f827256a0585c29cf86460'),
    'clusterctl/onboarding_source.py': (
        'ce4205dde4f27075c045001e271432033cec87c52104bbb4c069de02fe3b3576',
        '9b827c0bcac9326c0adecf100d314a44987eeea06f52dc260a57ac943bdab9dd'),
    'clusterctl/onboarding_target.py': (
        '37788e468b89edb197adba1d55ae51d0065c94c90e3368ca1ca904795a33016c',
        '1702b22854fa53813e4447ff074f13a7655924821b83ecbadb907ecc88c0cf53'),
    'clusterctl/onboarding_receiving_update.py': (
        '8f5be18610309fad59c63cb684168d22cef9e3b2e57cc424aab7847c31b1f0cf',
        '2933125eb5bb45e07c7ea09663a144a93bb7c74f85cd1d4d90598528774effe0'),
    'tools/qualify_candidate_admission.py': (
        'a6a1a179866b75ba5cd60a51f3f716d7a2977d45a98b5cb7857706696da7a61f',
        '3ca13a6c089cfb988c9f2da2471f0cf152cfa8151e0f19e9af354ec456d90548'),
}

ADMISSION_RECOVERY_HASHES = {
    'clusterctl/onboarding_group_admission.py': (
        '69caac1428de643a939346d07ebf412dd5531d02c9846dd0d18a97e4a69252fb',
        '85eae49047b5615921ab7ca4a7e577f2622a2ebc3faef41bc0317be9bcff9d40'),
    'clusterctl/onboarding_group_session.py': (
        'f7f1f8cf751519353d736dbe7eed51f583e55d1d47bb6d74deda8bc42a7db4e5',
        'e3f27c6db5f406dc123ed688783fb831d47b8581eb55302e5cb5290920d2616d'),
    'clusterctl/onboarding_group_recovery.py': (
        None, 'd7bf441a0245c29314217c0ca06dff7f19914f57d901fb8491c536e04a735ede'),
    'clusterctl/onboarding_receiving_update.py': (
        'f42a0c069d412a3ee0747a308dba2f0e047cd4848341500008015709433a7f17',
        '8f5be18610309fad59c63cb684168d22cef9e3b2e57cc424aab7847c31b1f0cf'),
    'tools/build_onboarding_code.py': (
        'b96435ac875ae248e622ae79bd228b9b2767283f7cc9c63e7d4a935a0a98853b',
        '59823fda3e12fee104e37df59b85c6881acae71bb86515bed09e6b2d64cd14bb'),
    'tools/check_rc_types.py': (
        'ee15068551964a6ecbe37150a14514b48e6f498456fe71cd23210b4ca60d8f71',
        '6358073f70f35eb36c776481db64832045dd4158a471133fadb19070f4ea5b41'),
}


ADMISSION_SESSION_HASHES = {
    'clusterctl/onboarding_group_session.py': (
        None,
        'f7f1f8cf751519353d736dbe7eed51f583e55d1d47bb6d74deda8bc42a7db4e5'),
    'clusterctl/onboarding_group_admission.py': (
        '5c170305bcb180b87d508daf9f495d9ed5b2e58a0594d020beb1e594469f8365',
        '69caac1428de643a939346d07ebf412dd5531d02c9846dd0d18a97e4a69252fb'),
    'clusterctl/onboarding_source.py': (
        '4b932918af2ed6b3d70437f2a124baa14ee58502d0e9fd8ed0f8e508f99328d1',
        'ce4205dde4f27075c045001e271432033cec87c52104bbb4c069de02fe3b3576'),
    'clusterctl/onboarding_target.py': (
        '906ecf1a71e307798bcc983f21901ef5955949cc38ef22a62f3320aad353fcf8',
        '37788e468b89edb197adba1d55ae51d0065c94c90e3368ca1ca904795a33016c'),
    'clusterctl/onboarding_host.py': (
        'f98114c97e8c5164623cc57895adb8cb7814269dd2a1f8ee7be6ea69d6b03b38',
        '5bd8401f19d11b784f4b893df1f3c326fb3afb425286f9cea57745cba7ac3f30'),
    'clusterctl/onboarding_receiving_update.py': (
        '61394fc4b4b756571b04946f3c8a087d994c23bd9436834fb08285a961f98ada',
        'f42a0c069d412a3ee0747a308dba2f0e047cd4848341500008015709433a7f17'),
    'tools/build_onboarding_code.py': (
        'a5e32fcc064e8254ea49433ec991d81b67ddfffab34c5d85ab741c24a57db999',
        'b96435ac875ae248e622ae79bd228b9b2767283f7cc9c63e7d4a935a0a98853b'),
    'tools/check_rc_types.py': (
        '5f6657b8f3da3e0e1b5cd7a593ff61cdb45d8b553faf4f4159691424c6bdc508',
        'ee15068551964a6ecbe37150a14514b48e6f498456fe71cd23210b4ca60d8f71'),
}


ADMISSION_SOCIAL_HASHES = {
    'clusterctl/onboarding_group_coordinator.py': (
        '4f3bf747fb5bd8dc83a99677217192bf5cce6903b2ea72ee35789befa4b5cdd4',
        '46d3d178394dc4bfd7c952055c7a778b394e103c7ff9be63b514895b1883e5cd'),
    'clusterctl/onboarding_group_admission.py': (
        '4e4f9e76535c5c48143a0ec63f7cdccddd1d7cc48cbebb55b8fb34aa98aa8145',
        '5c170305bcb180b87d508daf9f495d9ed5b2e58a0594d020beb1e594469f8365'),
    'clusterctl/onboarding_receiving_update.py': (
        'ef49165b01dc6a46f9a0f6cb0e35b82a83007a370ee5f9bf8b3f10b7ed53bc45',
        '61394fc4b4b756571b04946f3c8a087d994c23bd9436834fb08285a961f98ada'),
}


ADMISSION_BARRIER_HASHES = {'clusterctl/onboarding_receiving_update.py': (
    'c80657d8f9256b1dfb32689d084370e4c0dc3a7c419020a1843ff45c17245eff',
    'ef49165b01dc6a46f9a0f6cb0e35b82a83007a370ee5f9bf8b3f10b7ed53bc45')}


ADMISSION_PROGRESS_HASHES = {'clusterctl/onboarding_host.py': (
    '6bb8673868561f11fa80ce75899935cc65c4e224e75b8e0c20ea4e2b74958293',
    'f98114c97e8c5164623cc57895adb8cb7814269dd2a1f8ee7be6ea69d6b03b38')}


NATIVE_DROPIN_HASHES = {'clusterctl/onboarding_service.py': (
    '9048ed4846f33d7f9138b1d9cb68dd44b9aac24ec6537f367fb5c678a6fd427f',
    'ffb6dbe5c2ac189e425721bda61934e991e852e30f05d492fcf2289752351a0b')}


def receiving_support_only(root: Path, base: str, names: set[str], *, hashes: dict | None = None) -> bool:
    hashes = RECEIVING_SUPPORT_HASHES if hashes is None else hashes
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        return False
    for name in names:
        before = subprocess.run(['git','show',base+':'+name],cwd=root,capture_output=True,check=False)
        try:
            actual = (hashlib.sha256(before.stdout).hexdigest(),
                      hashlib.sha256((root/name).read_bytes()).hexdigest())
        except OSError:
            return False
        if hashes[name][0] is None:
            # A reviewed added module requires actual absence in a valid Git
            # tree, not merely a failed git-show or an unknown base revision.
            absent = subprocess.run(['git', 'ls-tree', '--name-only', base, '--', name],
                cwd=root, capture_output=True, check=False)
            if absent.returncode or absent.stdout:
                return False
            actual = (None, actual[1])
        elif before.returncode:
            return False
        if actual != hashes[name]:
            return False
    return True


OWNER_DIAGNOSTIC_ADDITION = b"""            if argv[0] == 'exec' and 'clusterctl.onboarding_owner_control' in argv:
                from .onboarding_owner_control import PUBLIC_ERRORS
                for line in result.stderr.splitlines():
                    try:
                        detail = json.loads(line)
                    except ValueError:
                        continue
                    if (isinstance(detail, dict) and set(detail) == {'error'}
                            and isinstance(detail.get('error'), str)
                            and detail.get('error') in PUBLIC_ERRORS):
                        raise OnboardingError(detail['error'])
"""

OWNER_CLIENT_DIAGNOSTIC_ADDITION = b"""            public_errors: frozenset[str] = frozenset()
            if argv[0] == 'exec' and 'clusterctl.onboarding_owner_control' in argv:
                from .onboarding_owner_control import PUBLIC_ERRORS
                public_errors = PUBLIC_ERRORS
            elif argv[0] == 'exec' and 'clusterctl.onboarding_owner_client' in argv:
                from .onboarding_owner_client import _PUBLIC_STARTUP_ERRORS
                public_errors = _PUBLIC_STARTUP_ERRORS | {'native_matrix_tool_startup_refused'}
            if public_errors:
                for line in result.stderr.splitlines():
                    try:
                        detail = json.loads(line)
                    except ValueError:
                        continue
                    if (isinstance(detail, dict) and set(detail) == {'error'}
                            and isinstance(detail.get('error'), str)
                            and detail.get('error') in public_errors):
                        raise OnboardingError(detail['error'])
"""

OWNER_TRANSPORT_ORIGINAL = b'''        except (OSError, subprocess.TimeoutExpired):
            raise OnboardingError("onboarding_host_operation_failed") from None
'''
OWNER_TRANSPORT_DIAGNOSTIC = b'''        except (OSError, subprocess.TimeoutExpired) as error:
            if timeout_seconds is not None and argv[0] == 'exec' and 'clusterctl.onboarding_owner_control' in argv:
                code = ('receiving_host_deadline_expired' if isinstance(error, subprocess.TimeoutExpired)
                    else 'receiving_host_launch_failed')
                raise OnboardingError(code) from None
            raise OnboardingError("onboarding_host_operation_failed") from None
'''


def owner_diagnostics_only(root: Path, base: str) -> bool:
    """Recognize exact covered owner diagnostic changes; reject any other Host delta."""
    if not re.fullmatch(r'[0-9a-f]{40}', base):
        return False
    name = 'clusterctl/onboarding_host.py'
    before = subprocess.run(['git', 'show', base + ':' + name], cwd=root,
        capture_output=True, check=False)
    if before.returncode:
        return False
    current = (root / name).read_bytes()
    if (current.count(OWNER_TRANSPORT_DIAGNOSTIC) == 1 and
            current.replace(OWNER_TRANSPORT_DIAGNOSTIC, OWNER_TRANSPORT_ORIGINAL, 1) == before.stdout):
        return True
    for addition in (OWNER_DIAGNOSTIC_ADDITION, OWNER_CLIENT_DIAGNOSTIC_ADDITION):
        if current.count(addition) != 1:
            continue
        original = current.replace(addition, b'', 1)
        if original == before.stdout:
            return True
        if (addition == OWNER_CLIENT_DIAGNOSTIC_ADDITION
                and before.stdout.count(OWNER_DIAGNOSTIC_ADDITION) == 1
                and before.stdout.replace(OWNER_DIAGNOSTIC_ADDITION, b'', 1) == original):
            return True
    return False


def select(changed: list[str], root: Path, *, base: str = '') -> tuple[str, list[str]]:
    visibility_rollout_files = {'tools/tribe_visibility.py','tests/test_tribe_visibility.py',
                                'docs/operations/tribe-visibility.md'}
    visibility_rollout_tests = ['tests/test_tribe_visibility.py',
        'tests/test_native_code_maintenance_cli.py','tests/test_onboarding_owner_control.py',
        'tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if ({'tools/tribe_visibility.py','tests/test_tribe_visibility.py'} <= set(changed)
            and set(changed) <= visibility_rollout_files | CI_FILES
            and all((root / path).is_file() for path in visibility_rollout_tests)):
        # This operator calls unchanged native owners. Keep its consumers and
        # process/CLI contracts; changes to any owner/transport/SDK retain full CI.
        return 'peer', visibility_rollout_tests

    if ('clusterctl/onboarding_worker.py' in changed
            and set(changed) <= COMPANION_COMMAND_FILES | CI_FILES | RUNBOOK_DOCS
            and all((root/path).is_file() for path in COMPANION_COMMAND_TESTS)
            and companion_entry_only(root, base)):
        # Existing CLI/job/Home/owner contracts still run. SDK, native admission,
        # worker execution and physical recovery have not changed here.
        return 'peer', list(COMPANION_COMMAND_TESTS)

    coordinator_files = {'clusterctl/onboarding_group_coordinator.py',
                         'tests/test_onboarding_group_coordinator.py',
                         'tests/test_onboarding_group_finisher.py'}
    coordinator_tests = ['tests/test_onboarding_group_coordinator.py',
                         'tests/test_onboarding_group_finisher.py',
                         'tests/test_receiving_update_journal.py',
                         'tests/test_onboarding_progress.py',
                         'tests/test_onboarding_worker_install.py',
                         'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    # Exact verified admission deltas precede broader receiving profiles.
    barrier_files = {'clusterctl/onboarding_receiving_update.py',
                     'tests/test_receiving_cohort_control.py'}
    barrier_tests = ['tests/test_receiving_cohort_control.py', *coordinator_tests]
    if ('clusterctl/onboarding_receiving_update.py' in changed
            and set(changed) <= barrier_files | coordinator_files | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in barrier_tests)
            and receiving_support_only(root, base, set(ADMISSION_BARRIER_HASHES), hashes=ADMISSION_BARRIER_HASHES)):
        return 'ci', barrier_tests
    native_h8_files = {'clusterctl/rebirth_host.py', 'clusterctl/rebirth_native.py',
        'clusterctl/onboarding_source.py', 'tests/test_rebirth_native.py',
        'docs/runbooks/rebirth-native-profile.md'}
    native_h8_tests = ['tests/test_rebirth_native.py', 'tests/test_rebirth.py',
        'tests/test_onboarding_source.py', 'tests/test_onboarding_group_authorities.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if ({'clusterctl/rebirth_host.py', 'clusterctl/rebirth_native.py',
         'tests/test_rebirth_native.py'} <= set(changed)
            and set(changed) <= native_h8_files | CI_FILES
            and all((root / name).is_file() for name in native_h8_tests)):
        # Keep real H7/H8, shared lease and native/group loading contracts.
        # No backup, relocation, SDK artifacts or provider implementation changes.
        return 'peer', native_h8_tests
    native_backup_files = {'scripts/native-restic-init.py',
        'scripts/native-body-capture.py', 'tests/test_native_body_capture.py',
        'tests/test_native_restic_init.py', 'docs/runbooks/native-body-backup.md',
        'docs/design/backup-targets.md', 'docs/design/quiesced-snapshots.md'}
    native_backup_tests = ['tests/test_native_restic_init.py', 'tests/test_native_body_capture.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (({'scripts/native-restic-init.py', 'tests/test_native_restic_init.py'} <= set(changed)
             or {'scripts/native-body-capture.py', 'tests/test_native_body_capture.py'} <= set(changed))
            and set(changed) <= native_backup_files | CI_FILES
            and all((root / name).is_file() for name in native_backup_tests)):
        return 'native-backup', native_backup_tests
    predecessor_status = {'clusterctl/onboarding_target.py', 'clusterctl/onboarding_owner_control.py',
                          'tests/test_onboarding_target.py', 'tests/test_onboarding_owner_control.py',
                          'tests/test_guest_owner_bootstrap.py'}
    if ({'clusterctl/onboarding_target.py', 'clusterctl/onboarding_owner_control.py'} <= set(changed)
            and set(changed) <= predecessor_status | CI_FILES | RUNBOOK_DOCS):
        # Reuse the native bootstrap and whole maintenance consumer closure.
        # No SDK, custody, admission or resource-authority source changed.
        tests = list(dict.fromkeys((*MAINTENANCE_TESTS,
            'tests/test_onboarding_target.py', 'tests/test_guest_owner_bootstrap.py',
            'tests/test_onboarding_runtime.py')))
        if all((root / path).is_file() for path in tests):
            return 'peer', tests
    runtime_files = {'clusterctl/onboarding_runtime.py', 'tests/test_onboarding_runtime.py'}
    view_files = {'clusterctl/onboarding_views.py', 'tests/test_onboarding_views.py'}
    runtime_tests = ['tests/test_onboarding_runtime.py', 'tests/test_onboarding_views.py',
                     'tests/test_onboarding_source.py', 'tests/test_onboarding_admission.py',
                     'tests/test_onboarding_group.py', 'tests/test_onboarding_group_authorities.py',
                     'tests/test_guest_service_bootstrap.py', 'tests/test_guest_owner_bootstrap.py',
                     'tests/test_guest_bootstrap_controller.py',
                     'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if ((runtime_files <= set(changed) or view_files <= set(changed))
            and set(changed) <= runtime_files | view_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in runtime_tests)):
        # Child launch/readiness, real admission, group composition and both
        # qualified guest bootstrap routes. Unchanged SDK builders and Source
        # expansion need no repeat; broader/shared edits retain their coverage.
        return 'peer', runtime_tests
    integration_files = {'clusterctl/same_being_integration.py', 'clusterctl/same_being_operator.py',
                         'tests/test_same_being_integration.py', 'tests/test_same_being_operator.py',
                         'tests/test_behavior_native.py', 'docs/runbooks/same-being-integration.md',
                         'clusterctl/skill_update_installer.py', 'support/skills-update/PROVENANCE.json'}
    integration_tests = ['tests/test_same_being_operator.py', 'tests/test_behavior_delta.py',
                         'tests/test_behavior_native.py', 'tests/test_operation_journal.py',
                         'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    bootstrap_files = {'clusterctl/onboarding_source.py', 'clusterctl/onboarding_receiving_update.py',
                       'clusterctl/receiving_maintenance.py', 'tests/test_receiving_maintenance.py',
                       'tests/test_source_owner_adapter.py', 'tests/test_receiving_cohort_control.py',
                       'tools/build_onboarding_sdk.py', 'tools/build_receiving_maintenance.py',
                       'tests/test_onboarding_source.py', 'tests/test_source_bootstrap.py',
                       'tests/test_onboarding_sdk.py', 'docs/runbooks/tribu-sdk-successor.md'}
    bootstrap_tests = sorted(set(LOADED_STARTUP_TESTS) | set(MAINTENANCE_TESTS) | set(integration_tests))
    if (set(changed) & (bootstrap_files - RUNBOOK_DOCS)
            and set(changed) & (integration_files - RUNBOOK_DOCS)
            and set(changed) <= bootstrap_files | integration_files | CI_FILES
            and all((root / name).is_file() for name in bootstrap_tests)
            and (root / 'tests/test_same_being_integration.py').is_file()):
        return 'integration-bootstrap', bootstrap_tests
    if (set(changed) & (integration_files - RUNBOOK_DOCS) and set(changed) <= integration_files | CI_FILES
            and all((root / name).is_file() for name in integration_tests)
            and (root / 'tests/test_same_being_integration.py').is_file()):
        # The workflow separately runs the composed cases against exact owning
        # sources, without replacing the normal installed Matrix pin.
        return 'integration', integration_tests
    behavior_files = {'clusterctl/behavior_delta.py', 'tests/test_behavior_delta.py',
                      'tests/test_behavior_native.py', 'docs/runbooks/same-being-behavior.md',
                      'tools/check_rc_types.py'}
    behavior_tests = ['tests/test_behavior_delta.py', 'tests/test_behavior_native.py',
                      'tests/test_operation_journal.py', 'tests/test_ci_scope.py',
                      'tests/test_ci_workflow.py']
    if (set(changed) & behavior_files and set(changed) <= behavior_files | CI_FILES
            and all((root / name).is_file() for name in behavior_tests)):
        return 'behavior', behavior_tests
    if (set(changed) & {'clusterctl/onboarding_runtime_health.py','tests/test_runtime_health_enrollment.py'}
            and set(changed) <= RUNTIME_HEALTH_FILES | CI_FILES
            and all((root / path).is_file() for path in RUNTIME_HEALTH_TESTS)):
        return 'telegram', list(RUNTIME_HEALTH_TESTS)
    if (changed and set(changed) & {'clusterctl/native_codex_supervisor.py',
                                   'tests/test_native_codex_supervisor.py'}
            and set(changed) <= NATIVE_SUPERVISOR_FILES | CI_FILES
            and all((root / path).is_file() for path in NATIVE_SUPERVISOR_TESTS)):
        return 'telegram', list(NATIVE_SUPERVISOR_TESTS)
    if (changed and set(changed) & {'tools/refresh_hosted_codex_login.py',
                                   'tests/test_hosted_codex_login_refresh.py',
                                   'tools/renew_shared_codex_login.py',
                                   'tests/test_shared_codex_login_renewal.py'}
            and set(changed) <= LOGIN_RECOVERY_FILES | CI_FILES
            and all((root / path).is_file() for path in LOGIN_RECOVERY_TESTS)):
        return 'account', list(LOGIN_RECOVERY_TESTS)
    closeout_files = {'tools/close_completed_onboarding.py', 'tests/test_onboarding_closeout.py',
                      'docs/operations/onboarding-closeout.md'}
    closeout_tests = ['tests/test_onboarding_closeout.py', 'tests/test_onboarding.py',
                      'tests/test_onboarding_progress.py', 'tests/test_receiving_worker.py',
                      'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & closeout_files and set(changed) <= closeout_files | CI_FILES
            and all((root / name).is_file() for name in closeout_tests)):
        return 'peer', closeout_tests
    reader_fixtures = {'tests/fixtures/receiving_reader/canonical.py',
        'tests/fixtures/receiving_reader/release_compatibility.py',
        'tests/fixtures/receiving_reader/PROVENANCE.json'}
    if ({'clusterctl/onboarding_receiving_update.py', 'tests/test_receiving_cohort_control.py'} <= set(changed)
            and set(changed) & reader_fixtures
            and set(changed) <= MAINTENANCE_FILES | reader_fixtures | CI_FILES | RUNBOOK_DOCS):
        # A cohort policy plus its attributed public reader fixture needs the
        # existing native/cohort and installed-reader checks, not unrelated
        # physical recovery, archive, accounts or admission qualification.
        tests = list(dict.fromkeys((*MAINTENANCE_TESTS, *UPDATE_PREFLIGHT_TESTS)))
        if all((root / path).is_file() for path in tests):
            return 'peer', tests
    guest_controller_files = {'clusterctl/onboarding_receiving_update.py',
        'tests/test_guest_bootstrap_controller.py'}
    if (guest_controller_files <= set(changed)
            and set(changed) <= guest_controller_files | CI_FILES | RUNBOOK_DOCS):
        # The shared receiving module still needs its Source, guest, journal,
        # SDK/preflight and maintenance contracts; unrelated application suites
        # and disposable host jobs do not qualify this controller-only change.
        tests = list(dict.fromkeys((*LOADED_STARTUP_TESTS, *MAINTENANCE_TESTS)))
        if all((root / name).is_file() for name in tests):
            return 'peer', tests
    remote_incus_files = {'clusterctl/onboarding_host.py', 'clusterctl/onboarding_managed.py',
        'clusterctl/vm_body.py', 'tests/test_onboarding_host.py', 'tests/test_onboarding_managed.py',
        'tests/test_vm_body.py', 'docs/operations/children-admission.md'}
    remote_incus_tests = list(dict.fromkeys((*NATIVE_RECEIVING_TESTS,
        'tests/test_vm_body.py', 'tests/test_onboarding_group_session.py',
        'tests/test_onboarding_group_coordinator.py', 'tests/test_onboarding_group_recovery.py')))
    if ({'clusterctl/onboarding_host.py', 'clusterctl/onboarding_managed.py', 'clusterctl/vm_body.py',
            'tests/test_vm_body.py', 'tests/test_onboarding_host.py', 'tests/test_onboarding_managed.py'} <= set(changed)
            and set(changed) <= remote_incus_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in remote_incus_tests)
            and remote_incus_source_only(root, base)):
        return 'peer', remote_incus_tests
    vm_placement_files = {'clusterctl/native_body.py', 'clusterctl/vm_body.py',
                          'tests/test_native_body.py', 'tests/test_vm_body.py',
                          'tools/build_receiving_maintenance.py', 'tools/check_rc_types.py'}
    if ({'clusterctl/native_body.py', 'clusterctl/vm_body.py', 'tests/test_vm_body.py'} <= set(changed)
            and set(changed) <= vm_placement_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in NATIVE_RECEIVING_TESTS)):
        # New local agent transport reuses native OS maintenance; no changes to
        # provisioning, SDK authority, admission, network or model execution.
        return 'peer', list(NATIVE_RECEIVING_TESTS)
    native_profile_files = {'clusterctl/native_body.py', 'tests/test_native_body.py',
        'clusterctl/onboarding_service.py',
        'clusterctl/onboarding_host.py', 'clusterctl/onboarding_receiving_update.py',
        'tests/test_onboarding_service.py', 'tests/test_guest_service_bootstrap.py',
        'tests/test_guest_bootstrap_controller.py', 'tests/test_onboarding_peer_host.py'}
    native_profile_tests = list(dict.fromkeys((*MAINTENANCE_TESTS,
        'tests/test_onboarding_service.py', 'tests/test_guest_service_bootstrap.py',
        'tests/test_guest_owner_bootstrap.py', 'tests/test_onboarding_managed.py',
        'tests/test_onboarding_peer_host.py')))
    if ({'clusterctl/onboarding_service.py', 'tests/test_onboarding_service.py',
            'clusterctl/onboarding_receiving_update.py',
            'tests/test_guest_bootstrap_controller.py'} <= set(changed)
            and set(changed) <= native_profile_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in native_profile_tests)
            and ('clusterctl/onboarding_host.py' not in changed
                 or native_profile_host_only(root, base))):
        return 'peer', native_profile_tests
    host = {'clusterctl/onboarding_host.py', 'tests/test_onboarding_host.py'}
    transport_pairs = ({'clusterctl/native_body.py', 'tests/test_native_body.py'},
                       {'clusterctl/vm_body.py', 'tests/test_vm_body.py'})
    if (any(pair <= set(changed) for pair in transport_pairs)
            and set(changed) <= NATIVE_RECEIVING_FILES | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in NATIVE_RECEIVING_TESTS)):
        # Native and VM placement share the carrier, verified code copying and
        # clock contracts. Keep all owner/bootstrap/host/worker consumers. A VM
        # iteration must not need a fresh source hash or a native_body edit to
        # avoid unrelated applications/archive/physical-recovery qualification.
        return 'peer', list(NATIVE_RECEIVING_TESTS)
    maintenance_orchestration = {'clusterctl/receiving_maintenance.py',
        'tests/test_receiving_maintenance.py', 'tests/test_guest_bootstrap_controller.py'}
    orchestration_tests = ['tests/test_receiving_maintenance.py',
        'tests/test_guest_bootstrap_controller.py', 'tests/test_receiving_cohort_control.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if ({'clusterctl/receiving_maintenance.py', 'tests/test_receiving_maintenance.py'} <= set(changed)
            and set(changed) <= maintenance_orchestration | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in orchestration_tests)):
        # The owner/native/carrier implementations are unchanged. Exercise the
        # real composed controllers and retained maintenance/CI boundaries;
        # reuse their existing qualification instead of rerunning body setup.
        return 'peer', orchestration_tests
    controller_preparation_files = {'clusterctl/onboarding_receive_flow.py',
        'tests/test_onboarding_receive_flow.py', 'clusterctl/onboarding_receive_specification.py',
        'tests/test_onboarding_receive_specification.py'}
    if ({'clusterctl/onboarding_receive_flow.py', 'tests/test_onboarding_receive_flow.py'} <= set(changed)
            and set(changed) <= controller_preparation_files | coordinator_files | CI_FILES | RUNBOOK_DOCS):
        # Compose the existing metadata/caller and maintenance checks. Native
        # owner, SDK, custody, service, archive and provider implementations are
        # unchanged; editing any of them still selects their broader profile.
        tests = list(dict.fromkeys((*MAINTENANCE_TESTS, *coordinator_tests,
            *UPDATE_PREFLIGHT_TESTS)))
        if all((root / path.split('::', 1)[0]).is_file() for path in tests):
            return 'peer', tests
    if (({'clusterctl/receiving_maintenance.py', 'tests/test_receiving_maintenance.py'} <= set(changed)
            or {'clusterctl/onboarding_receiving_update.py', 'tests/test_receiving_cohort_control.py'} <= set(changed)
            or {'clusterctl/onboarding_receiving_update.py', 'tests/test_current_reader_refresh.py'} <= set(changed))
            and set(changed) <= MAINTENANCE_FILES | host | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in MAINTENANCE_TESTS)
            and ('clusterctl/onboarding_host.py' not in changed or owner_diagnostics_only(root, base))):
        return 'peer', list(MAINTENANCE_TESTS)
    admission_link_files = {'deploy/systemd/children-cluster-admission.service',
                            'deploy/systemd/children-cluster-admission.socket',
                            'docs/operations/children-admission.md'}
    admission_link_tests = ['tests/test_admission.py', 'tests/test_production_fences.py',
                            'tests/test_operational_assets.py', 'tests/test_ci_scope.py',
                            'tests/test_ci_workflow.py']
    if (set(changed) & admission_link_files and set(changed) <= admission_link_files | CI_FILES
            and all((root / name).is_file() for name in admission_link_tests)):
        return 'peer', admission_link_tests
    bounded_cleanup_files = {'tools/storage_hygiene.py','tests/test_storage_hygiene.py',
        'tools/children_cache_cleanup.py','tests/test_children_cache_cleanup.py',
        'tools/children_daily.py','tests/test_children_daily.py',
        'deploy/systemd/children-cache-cleanup.service',
        'deploy/systemd/children-cache-cleanup.service.d/zzzz-children-no-new-privileges.conf',
        'docs/operations/host-storage-hygiene.md'}
    bounded_cleanup_tests = ['tests/test_storage_hygiene.py','tests/test_children_cache_cleanup.py',
        'tests/test_children_daily.py','tests/test_children_package_guard.py',
        'tests/test_children_package_selection.py','tests/test_children_package_maintenance.py',
        'tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if (set(changed) & {'tools/children_cache_cleanup.py','tests/test_children_cache_cleanup.py'}
            and set(changed) <= bounded_cleanup_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in bounded_cleanup_tests)):
        return 'peer', bounded_cleanup_tests
    component_files={'tools/children_known_exploitation.py','tests/test_children_known_exploitation.py',
        'tools/children_application_inventory.py','tests/test_children_application_inventory.py',
        'tools/children_daily.py','tests/test_children_daily.py',
        'docs/operations/children-known-exploitation.md','docs/operations/children-application-inventory.md'}
    component_tests=['tests/test_children_known_exploitation.py','tests/test_children_application_inventory.py',
        'tests/test_children_daily.py','tests/test_children_public_advisories.py','tests/test_children_browser.py',
        'tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if ({'tools/children_known_exploitation.py','tools/children_application_inventory.py','tools/children_daily.py'}<=set(changed)
            and set(changed)<=component_files | CI_FILES | RUNBOOK_DOCS
            and all((root/name).is_file() for name in component_tests)):
        return 'peer',component_tests
    kev_files = {'tools/children_known_exploitation.py','tests/test_children_known_exploitation.py',
        'tools/children_daily.py','tests/test_children_daily.py',
        'docs/operations/children-known-exploitation.md'}
    kev_tests = ['tests/test_children_known_exploitation.py','tests/test_children_daily.py',
        'tests/test_children_public_advisories.py','tests/test_children_application_inventory.py',
        'tests/test_children_browser.py','tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if (set(changed) & {'tools/children_known_exploitation.py','tests/test_children_known_exploitation.py'}
            and set(changed) <= kev_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in kev_tests)):
        return 'peer', kev_tests
    advisory_files = {'tools/children_public_advisories.py',
        'tests/test_children_public_advisories.py','tools/children_daily.py',
        'tests/test_children_daily.py','support/children-maintenance/public-python-packages.json',
        'docs/operations/children-public-advisories.md'}
    advisory_tests = ['tests/test_children_public_advisories.py','tests/test_children_daily.py',
        'tests/test_children_application_inventory.py','tests/test_children_browser.py',
        'tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if (set(changed) & {'tools/children_public_advisories.py','tests/test_children_public_advisories.py'}
            and set(changed) <= advisory_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in advisory_tests)):
        return 'peer', advisory_tests
    incus_provenance_files = {'tools/children_incus_provenance.py',
        'tests/test_children_incus_provenance.py', 'docs/operations/children-application-inventory.md'}
    incus_provenance_tests = ['tests/test_children_incus_provenance.py',
        'tests/test_children_package_selection.py', 'tests/test_children_package_guard.py',
        'tests/test_children_application_inventory.py', 'tests/test_children_daily.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & {'tools/children_incus_provenance.py', 'tests/test_children_incus_provenance.py'}
            and set(changed) <= incus_provenance_files | CI_FILES | RUNBOOK_DOCS
            and all((root/name).is_file() for name in incus_provenance_tests)):
        return 'peer', incus_provenance_tests
    application_files = {'tools/children_application_inventory.py',
        'tests/test_children_application_inventory.py','tools/children_daily.py',
        'tests/test_children_daily.py','docs/operations/children-application-inventory.md',
        'docs/operations/children-daily.md'}
    application_tests = ['tests/test_children_application_inventory.py',
        'tests/test_children_daily.py','tests/test_children_browser.py',
        'tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if (set(changed) & {'tools/children_application_inventory.py','tests/test_children_application_inventory.py'}
            and set(changed) <= application_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in application_tests)):
        return 'peer', application_tests
    browser_files = {'tools/children_browser.py','tests/test_children_browser.py',
        'deploy/systemd/user/kimi-webbridge-browser.service',
        'deploy/systemd/user/kimi-webbridge-daemon.service',
        'deploy/systemd/user/kimi-webbridge-display.service',
        'support/children-browser/PROVENANCE.json',
        'docs/operations/children-browser.md','tools/children_daily.py',
        'tests/test_children_daily.py','docs/operations/children-daily-observation.md'}
    browser_tests = ['tests/test_children_browser.py','tests/test_children_daily.py','tests/test_ci_scope.py',
                     'tests/test_ci_workflow.py']
    if (any(not name.startswith('docs/') for name in set(changed) & browser_files)
            and set(changed) <= browser_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in browser_tests)):
        return 'peer', browser_tests
    daily_files = {'tools/children_daily.py', 'tests/test_children_daily.py',
                   'docs/operations/children-daily.md',
                   'deploy/systemd/children-daily-inventory.service',
                   'deploy/systemd/children-daily-inventory.timer'}
    daily_tests = ['tests/test_children_daily.py', 'tests/test_operational_assets.py',
                   'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & daily_files and set(changed) <= daily_files | CI_FILES
            and all((root / name).is_file() for name in daily_tests)):
        return 'peer', daily_tests
    brotli_files={'tools/children_package_maintenance.py','tests/test_children_package_maintenance.py',
        'tools/children_package_guard.py','tests/test_children_package_guard.py',
        'tools/children_package_selection.py','tests/test_children_package_selection.py',
        'tools/qualify_children_package_guard.py','support/children-maintenance/brotli-package-policy.json',
        'docs/operations/children-brotli-maintenance.md',
        'deploy/systemd/children-guest-package-maintenance.service','deploy/systemd/children-packages-daily.service'}
    brotli_tests=['tests/test_children_package_maintenance.py','tests/test_children_package_selection.py',
        'tests/test_children_package_guard.py','tests/test_children_daily.py','tests/test_ci_scope.py','tests/test_ci_workflow.py']
    if ({'support/children-maintenance/brotli-package-policy.json','tools/children_package_guard.py',
            'tools/children_package_selection.py','tools/children_package_maintenance.py'} <= set(changed)
            and set(changed)<=brotli_files | CI_FILES | RUNBOOK_DOCS
            and all((root/name).is_file() for name in brotli_tests)):
        return 'peer',brotli_tests
    package_maintenance_files = {'tools/children_package_maintenance.py',
                                 'tests/test_children_package_maintenance.py',
                                 'deploy/systemd/children-guest-package-maintenance.service',
                                 'deploy/systemd/children-packages-daily.service'}
    package_maintenance_tests = ['tests/test_children_package_maintenance.py',
                                 'tests/test_children_package_selection.py',
                                 'tests/test_children_package_guard.py',
                                 'tests/test_children_daily.py',
                                 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & package_maintenance_files
            and set(changed) <= package_maintenance_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in package_maintenance_tests)):
        return 'peer', package_maintenance_tests
    package_selection_files = {'tools/children_package_selection.py',
                               'tests/test_children_package_selection.py',
                               'support/children-maintenance/browser-package-policy.json'}
    package_selection_tests = ['tests/test_children_package_selection.py',
                               'tests/test_children_package_guard.py',
                               'tests/test_children_daily.py',
                               'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & package_selection_files
            and set(changed) <= package_selection_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in package_selection_tests)):
        # Read-only signed metadata/download producer; changed guard/daily
        # implementations require their wider coverage instead of this scope.
        return 'peer', package_selection_tests
    package_guard_files = {'tools/children_package_guard.py',
                           'tools/qualify_children_package_guard.py',
                           'tests/test_children_package_guard.py'}
    package_guard_tests = ['tests/test_children_package_guard.py',
                           'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & package_guard_files
            and set(changed) <= package_guard_files | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in package_guard_tests)):
        # A read-only APT seam; no daemon, credentials, installer or guest lifecycle.
        return 'peer', package_guard_tests
    storage_files = {'tools/storage_hygiene.py', 'tests/test_storage_hygiene.py',
                     'docs/operations/host-storage-hygiene.md'}
    storage_tests = ['tests/test_storage_hygiene.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & storage_files and set(changed) <= storage_files | CI_FILES
            and all((root / name).is_file() for name in storage_tests)):
        return 'peer', storage_tests
    if (set(changed) & (OWNER_CONTROL_FILES - {'tools/check_rc_types.py'})
            and set(changed) <= OWNER_CONTROL_FILES | CI_FILES | RUNBOOK_DOCS
            and all((root / name).is_file() for name in OWNER_CONTROL_TESTS)):
        return 'peer', list(OWNER_CONTROL_TESTS)
    pins = {'requirements-weave.txt', 'clusterctl/onboarding_sdk.py', 'clusterctl/matrix_host.py'}
    detached_pins = pins - {'clusterctl/onboarding_sdk.py'}
    metadata = {'support/matrix-onboarding/PROVENANCE.json'} & set(changed)
    if (pins < set(changed) and sdk_pin_files_only(root, base, detached_pins)
            and (not metadata or sdk_pin_metadata_only(root, base))):
        remaining = sorted(set(changed) - detached_pins - metadata)
        profile, tests = select(remaining, root, base=base)
        if profile == 'peer' and all((root / path).is_file() for path in SDK_TESTS):
            # Compose existing receiving coverage with the full SDK contract.
            # Detached files were proven literal-only. Keep SDK source changes
            # in receiving qualification; unknown/sensitive edits stay broader.
            return 'sdk', list(dict.fromkeys((*tests, *SDK_TESTS)))
    host_files={'clusterctl/onboarding_host.py','tests/test_onboarding_host.py'}
    # A receiving release also installs its native owner attachment. Compose
    # the two existing coverage sets instead of falling through to unrelated
    # physical/archive/model qualification for this known combined delta.
    owner_files = OWNER_CLIENT_FILES - host_files
    owner_delta = bool(set(changed) & (owner_files - {'tools/check_rc_types.py'}))
    loaded_files = LOADED_STARTUP_FILES | owner_files
    loaded_tests = (tuple(dict.fromkeys((*LOADED_STARTUP_TESTS, *OWNER_CLIENT_TESTS)))
                    if owner_delta else LOADED_STARTUP_TESTS)
    host_tests=(*loaded_tests,'tests/test_onboarding_host.py',
                'tests/test_onboarding_host_ownership.py','tests/test_onboarding_managed.py',
                'tests/test_onboarding_peer_host.py')
    support = set(changed) & RECEIVING_SUPPORT_HASHES.keys()
    support_tests = (*host_tests, 'tests/test_being_seed.py')
    if (support and set(changed) <= loaded_files | CI_FILES | host_files
            | RECEIVING_SUPPORT_HASHES.keys() | {'tests/test_being_seed.py'}
            and all((root/path).is_file() for path in support_tests)
            and receiving_support_only(root, base, support)
            and (not (set(changed) & host_files)
                 or host_files <= set(changed) and host_observation_only(root, base))):
        return 'peer', list(dict.fromkeys(support_tests))
    if (host_files <= set(changed) and set(changed) <= loaded_files | CI_FILES | host_files
            and all((root/path).is_file() for path in host_tests) and host_observation_only(root,base)):
        return 'peer',list(dict.fromkeys(host_tests))
    if (({'tests/test_receiving_process_observation.py', 'tests/test_source_bootstrap.py',
            'tests/test_guest_owner_bootstrap.py'} & set(changed)
             or owner_delta and 'clusterctl/onboarding_receiving_update.py' in changed)
            and set(changed) <= loaded_files | CI_FILES
            and all((root / path).is_file() for path in loaded_tests)):
        # Actual same-connection/process startup, retained SDK and service paths.
        # No changed archive, physical recovery, authority or native model code.
        return 'peer', list(loaded_tests)
    if not changed:
        return 'full', ['tests']
    if set(changed) <= RUNBOOK_DOCS:
        return 'docs', []
    if set(changed) <= CI_FILES | RUNBOOK_DOCS:
        return 'ci', ['tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    execution_tests = ['tests/test_onboarding_group_recovery.py', 'tests/test_onboarding_group_session.py',
        'tests/test_onboarding_group_coordinator.py', 'tests/test_onboarding_group_finisher.py',
        'tests/test_source_bootstrap.py', 'tests/test_guest_bootstrap_controller.py',
        'tests/test_guest_service_bootstrap.py', 'tests/test_onboarding_managed.py',
        'tests/test_onboarding_host.py', 'tests/test_receiving_cohort_control.py',
        'tests/test_onboarding_release.py', 'tests/test_receiving_update_journal.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    execution_files = set(ADMISSION_EXECUTION_HASHES) | set(execution_tests) | {
        'tests/test_onboarding_group_admission.py', 'tests/test_onboarding_group_publication.py'}
    execution_source = set(changed) & ADMISSION_EXECUTION_HASHES.keys()
    if (execution_source and set(changed) <= execution_files | CI_FILES | RUNBOOK_DOCS
            and all((root/path).is_file() for path in execution_tests)
            and receiving_support_only(root, base, execution_source, hashes=ADMISSION_EXECUTION_HASHES)):
        # Exact changed effect consumers, with the candidate SDK only where the
        # real native governance/publication producer needs it. No model/physical
        # recovery suite or second execution of those native cases is required.
        publication = 'tests/test_onboarding_group_publication.py::test_cohort_publication_derives_native_acceptance_and_recovers_lost_results'
        return 'admission', [*execution_tests,
            *[publication+'['+outcome+']' for outcome in ('recover','continuation','continuation-late-ack')]]
    recovery_tests = ['tests/test_onboarding_group_recovery.py', 'tests/test_onboarding_group_session.py',
        'tests/test_onboarding_release.py', 'tests/test_receiving_update_journal.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    recovery_files = set(ADMISSION_RECOVERY_HASHES) | set(recovery_tests) | {'tests/test_onboarding_group_admission.py'}
    recovery_source = set(changed) & ADMISSION_RECOVERY_HASHES.keys()
    if (recovery_source and set(changed) <= recovery_files | CI_FILES | RUNBOOK_DOCS
            and all((root/path).is_file() for path in recovery_tests)
            and receiving_support_only(root, base, recovery_source, hashes=ADMISSION_RECOVERY_HASHES)):
        # Native inspection uses the candidate consumer once; no runtime, key,
        # lifecycle or model effect is introduced by the linked journal planner.
        return 'admission', recovery_tests
    session_tests = ['tests/test_onboarding_group_session.py', 'tests/test_onboarding_host.py',
        'tests/test_onboarding_host_ownership.py', 'tests/test_receiving_cohort_control.py',
        'tests/test_onboarding_group_coordinator.py', 'tests/test_onboarding_group_finisher.py',
        'tests/test_onboarding_release.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    session_files = set(ADMISSION_SESSION_HASHES) | set(session_tests) | {
        'tests/test_onboarding_group_admission.py'}
    session_source = set(changed) & ADMISSION_SESSION_HASHES.keys()
    if (session_source and set(changed) <= session_files | CI_FILES | RUNBOOK_DOCS
            and all((root/path).is_file() for path in session_tests)
            and receiving_support_only(root, base, session_source, hashes=ADMISSION_SESSION_HASHES)):
        return 'admission', session_tests
    social_files = set(ADMISSION_SOCIAL_HASHES) | {
        'tools/qualify_candidate_admission.py', 'tests/test_onboarding_group_admission.py',
        'tests/test_receiving_cohort_control.py', 'tests/test_onboarding_group_coordinator.py',
        'tests/test_onboarding_group_finisher.py'}
    social_tests = ['tests/test_receiving_cohort_control.py', 'tests/test_onboarding_group_coordinator.py',
                    'tests/test_onboarding_group_finisher.py', 'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    social_source = set(changed) & ADMISSION_SOCIAL_HASHES.keys()
    if (set(changed) & (social_files - {'tests/test_receiving_cohort_control.py'})
            and set(changed) <= social_files | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in social_tests)
            and (not social_source or receiving_support_only(root, base, social_source, hashes=ADMISSION_SOCIAL_HASHES))):
        # The native social consumer needs its explicit future SDK; identity
        # creation still uses the unchanged default producer in a separate process.
        return 'admission', social_tests
    if ('clusterctl/onboarding_group_coordinator.py' in changed
            and set(changed) <= coordinator_files | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in coordinator_tests)):
        # Orchestration/journal cadence only; changed native SDK, service,
        # authority or owner adapters retain their broader coverage.
        return 'ci', coordinator_tests
    progress_host = {'clusterctl/onboarding_host.py', 'tests/test_onboarding_host.py'}
    progress_tests = [*coordinator_tests, 'tests/test_onboarding_host.py']
    if ('clusterctl/onboarding_host.py' in changed
            and set(changed) <= coordinator_files | progress_host | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in progress_tests)
            and receiving_support_only(root, base, set(ADMISSION_PROGRESS_HASHES), hashes=ADMISSION_PROGRESS_HASHES)):
        return 'ci', progress_tests
    native_dropins = {'clusterctl/onboarding_service.py', 'clusterctl/onboarding_telegram.py',
                     'tests/test_onboarding_service.py', 'tests/test_onboarding_telegram.py'}
    native_tests = ['tests/test_onboarding_service.py', 'tests/test_onboarding_telegram.py',
                    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if ('clusterctl/onboarding_service.py' in changed
            and set(changed) <= native_dropins | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in native_tests)
            and receiving_support_only(root, base, set(NATIVE_DROPIN_HASHES), hashes=NATIVE_DROPIN_HASHES)):
        # Only the exact shared drop-in extraction is narrow. Arbitrary service
        # bootstrap, execution or selection edits keep broader qualification.
        return 'ci', native_tests
    echo_fixture = {'tests/integration/portal_admission_echo.py',
                    'tests/test_portal_admission_echo.py'}
    echo_tests = ['tests/test_portal_admission_echo.py',
                  'tests/test_ci_scope.py', 'tests/test_ci_workflow.py']
    if (set(changed) & echo_fixture
            and set(changed) <= echo_fixture | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in echo_tests)):
        # Only the opt-in external API double/composition changed. Any SDK,
        # receiving, authority or lifecycle implementation keeps its own scope.
        return 'ci', echo_tests
    if ({'clusterctl/onboarding_code_successor.py', 'tests/test_onboarding_code_successor.py'} <= set(changed)
            and set(changed) <= {'clusterctl/onboarding_code_successor.py',
                'tests/test_onboarding_code_successor.py'} | CI_FILES | RUNBOOK_DOCS
            and all((root / path.split('::', 1)[0]).is_file() for path in UPDATE_SELECTION_TESTS)):
        # Retained generation interpretation keeps SDK bytes, context, journal,
        # actual receiving launchers and host selectors. No dependency, custody,
        # archive or physical recovery implementation changed.
        return 'update-selection', list(UPDATE_SELECTION_TESTS)
    if ({'clusterctl/onboarding_receiving_update.py', 'tests/test_receiving_host_selection.py'} <= set(changed)
            and set(changed) <= HOST_SELECTION_FILES | CI_FILES
            and all((root / path).is_file() for path in HOST_SELECTION_TESTS)):
        # Runtime selector refresh, job fences and opt-in journal observation
        # CAS. Include existing journal consumers; no SDK/bootstrap, new native
        # authority, account, admission or service code is changed here.
        return 'host-selection', list(HOST_SELECTION_TESTS)
    if ({'clusterctl/onboarding_service.py', 'tests/test_receiving_update_selection.py'} <= set(changed)
            and set(changed) <= UPDATE_SELECTION_FILES | CI_FILES
            and all((root / path.split('::', 1)[0]).is_file() for path in UPDATE_SELECTION_TESTS)):
        # Exact SDK/import startup and unit CAS: qualify the actual receiving
        # launchers/admission and retained context, not archive export or new keys.
        return 'update-selection', list(UPDATE_SELECTION_TESTS)
    if ({'clusterctl/onboarding_receiving_update.py', 'tests/test_receiving_update_preflight.py'} <= set(changed)
            and set(changed) <= UPDATE_PREFLIGHT_FILES | CI_FILES
            and all((root / path).is_file() for path in UPDATE_PREFLIGHT_TESTS)):
        # Actual candidate process/offline installation, not service selection,
        # authority adoption, admission or dependency-pin qualification.
        return 'update-preflight', list(UPDATE_PREFLIGHT_TESTS)
    if ('clusterctl/onboarding_sdk.py' in changed
            and set(changed) <= SDK_BOOTSTRAP_FILES | CI_FILES
            and all((root / path).is_file() for path in SDK_BOOTSTRAP_TESTS)):
        # Offline bootstrap and immutable SDK generations only. Native authority,
        # admission, dependency pins and host mutations retain their broader scope.
        return 'sdk-bootstrap', list(SDK_BOOTSTRAP_TESTS)
    if ('tests/test_receiving_update_journal.py' in changed
            and set(changed) <= UPDATE_INTENT_FILES | CI_FILES
            and all((root / path).is_file() for path in UPDATE_INTENT_TESTS)):
        # Exact durable intent and retained-generation verification. Host/native
        # effect adapters, dependency pins and authority changes stay broader.
        return 'update-intent', list(UPDATE_INTENT_TESTS)
    observation_tests = ('tests/test_onboarding_target.py', 'tests/test_onboarding_managed.py',
        'tests/test_onboarding_owner_client.py', 'tests/test_onboarding_code_successor.py',
        'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')
    if ('clusterctl/onboarding_target.py' in changed
            and set(changed) <= {'clusterctl/onboarding_target.py',
                                'tests/test_onboarding_owner_client.py'} | CI_FILES
            and all((root/path).is_file() for path in observation_tests)):
        return 'portal', list(observation_tests)
    if ('tools/build_home_worker_successor.py' in changed
            and set(changed) <= HOME_WORKER_FILES | CI_FILES
            and all((root/path).is_file() for path in HOME_WORKER_TESTS)):
        return 'homes', list(HOME_WORKER_TESTS)
    if (set(changed) & {'clusterctl/onboarding_homes.py', 'clusterctl/onboarding_worker.py',
                        'tools/install_onboarding_worker.py', 'tests/test_onboarding_homes.py',
                        'clusterctl/onboarding_companion_homes.py', 'tests/test_onboarding_companion_homes.py'}
            and set(changed) <= HOME_PROVISION_FILES | CI_FILES
            and all((root/path).is_file() for path in HOME_PROVISION_TESTS)):
        return 'homes', list(HOME_PROVISION_TESTS)
    if (set(changed) & HOME_FILES and set(changed) <= HOME_FILES | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in HOME_TESTS)):
        # Home-only read authority retains auth and workflow contracts. Native
        # custody, dependencies, admission and provisioning changes stay full.
        return 'homes', list(HOME_TESTS)
    if ('tests/test_onboarding_group.py' in changed
            and set(changed) <= GROUP_FILES | CI_FILES
            and all((root / path.split('::', 1)[0]).is_file() for path in GROUP_TESTS)):
        # Signed group selection, exact SDK and native/receiving contracts.
        # No changed archive exporter, physical recovery or model lifecycle.
        return 'sdk', list(GROUP_TESTS)
    if (set(changed) & {'clusterctl/onboarding_peer.py', 'clusterctl/onboarding_runtime.py'}
            and set(changed) <= RECEIVING_RUNTIME_FILES | CI_FILES
            and all((root / path).is_file() for path in SDK_TESTS)):
        # This receiving adapter change keeps the complete existing native SDK,
        # admission, custody, current-authority and code-successor qualification.
        # It changes no archive/export, Incus mounts or physical recovery code.
        # Those changes, dependencies and authority primitives keep broader CI.
        return 'peer', list(SDK_TESTS)
    if ({'requirements-weave.txt', 'clusterctl/onboarding_sdk.py',
         'clusterctl/matrix_host.py'} <= set(changed)
            and set(changed) <= SDK_FILES | CI_FILES
            and all((root / path).is_file() for path in SDK_TESTS)):
        # One exact Matrix successor, not a general dependency upgrade. Cover
        # installed-byte integrity, native services, custody/authority, host
        # contracts and retained receiving context. Physical recovery and the
        # unrelated offline-release sandbox retain their own full profile.
        return 'sdk', list(SDK_TESTS)
    if ('clusterctl/onboarding_input.py' in changed
            and set(changed) <= INPUT_CACHE_FILES | CI_FILES
            and all((root / path).is_file() for path in INPUT_CACHE_TESTS)):
        return 'portal', list(INPUT_CACHE_TESTS)
    if (set(changed) & {'clusterctl/browser.py', 'clusterctl/onboarding_browser.py'}
            and set(changed) <= BROWSER_FILES | CI_FILES
            and all((root / path).is_file() for path in BROWSER_TESTS)):
        # Code-only browser installation retains context/SDK, job retries and
        # owner/API acceptance. No custody, dependency or recovery changes.
        return 'portal', list(BROWSER_TESTS)
    if (set(changed) & {'tools/export_local_matrix_identity.py', 'clusterctl/onboarding_local_body.py'}
            and set(changed) <= IDENTITY_EXPORT_FILES | CI_FILES
            and all((root / path).is_file() for path in IDENTITY_EXPORT_TESTS)):
        # Public export and report reuse keep real signed application/native
        # binding, writer locks, enrollment custody and HTTP owner contracts.
        # No SDK, physical recovery, body execution or authority code changes.
        return 'portal', list(IDENTITY_EXPORT_TESTS)
    if (set(changed) & {'clusterctl/onboarding_input.py', 'tests/test_onboarding_new.py'}
            and set(changed) <= NEW_SEED_FILES | CI_FILES
            and all((root / path).is_file() for path in NEW_SEED_TESTS)):
        # Fresh empty memory and maintained context execution retain owner
        # isolation, original SDK/context pins, native custody and all job/API
        # acceptance contracts. No changed dependency or physical recovery.
        return 'portal', list(NEW_SEED_TESTS)
    if ('clusterctl/onboarding_guest.py' in changed
            and set(changed) <= CONTEXT_COPY_FILES | CI_FILES
            and all((root / path).is_file() for path in CONTEXT_COPY_TESTS)):
        # File-copy recovery retains the full receiving, immutable SDK,
        # owner/job isolation and API contracts. Physical container recovery,
        # custody and dependency changes still require their wider profiles.
        return 'portal', list(CONTEXT_COPY_TESTS)
    if (set(changed) & {'tools/continue_seed_onboarding.py', 'tests/test_onboarding_continuation.py'}
            and set(changed) <= CONTINUATION_FILES | CI_FILES
            and all((root / path).is_file() for path in CONTINUATION_TESTS)):
        # The finite participant client keeps actual native two-phase signing,
        # private owner HTTP isolation, archive receiving and worker retries.
        # It changes no SDK, authority primitive or container recovery path.
        return 'portal', list(CONTINUATION_TESTS)
    if (set(changed) & {'clusterctl/onboarding_telegram.py', 'tests/test_onboarding_telegram.py'}
            and set(changed) <= TELEGRAM_FILES | CI_FILES
            and all((root / path).is_file() for path in TELEGRAM_TESTS)):
        # Qualified bridge software and SQLite/idle succession do not replace
        # a Matrix SDK, authority, body or container recovery implementation.
        return 'portal', list(TELEGRAM_TESTS)
    if (set(changed) & {'clusterctl/being_seed.py', 'tests/test_being_seed.py'}
            and set(changed) <= UPLOAD_FILES | CI_FILES
            and all((root / path).is_file() for path in UPLOAD_TESTS)):
        # Stream framing/resumption retains owner authorization, protected
        # archive integrity and receiving intake; no runtime/custody changes.
        return 'portal', list(UPLOAD_TESTS)
    if (set(changed) & {'clusterctl/onboarding_enrollment.py', 'tests/test_onboarding_existing.py'}
            and set(changed) <= ENROLLMENT_FILES | CI_FILES
            and all((root / path.split("::", 1)[0]).is_file() for path in ENROLLMENT_TESTS)):
        # Native existing-Root enrollment retains both custody ceremonies,
        # receiving crash recovery, exact SDK/context, owner HTTP isolation,
        # admission/fencing and signed Source coordination. Dependency pins,
        # authority primitives and physical recovery changes remain full.
        return 'onboarding', list(ENROLLMENT_TESTS)
    if (set(changed) & {'clusterctl/onboarding_transfer.py', 'tests/test_onboarding_transfer.py'}
            and set(changed) <= TRANSFER_FILES | CI_FILES
            and all((root / path).is_file() for path in TRANSFER_TESTS)):
        # Recipient and authenticated archive boundaries retain real receiving,
        # host input/plan, retry, native-owner and HTTP authorization contracts.
        # SDK/dependency/custody changes cannot select this narrow profile.
        return 'portal', list(TRANSFER_TESTS)
    if (set(changed) & {'clusterctl/onboarding_acceptance.py', 'tests/test_onboarding_acceptance.py'}
            and set(changed) <= HOSTED_CHECK_FILES | CI_FILES
            and all((root / path).is_file() for path in HOSTED_CHECK_TESTS)):
        # Read-only hosted metadata and owner witnesses retain the exact native
        # owner-client prerequisite, job/retry and HTTP isolation contracts.
        # Guest SDK, custody and dependency changes still require wider coverage.
        return 'portal', sorted(set(HOSTED_CHECK_TESTS))
    if (set(changed) & {'clusterctl/onboarding_owner_client.py', 'tests/test_onboarding_owner_client.py'}
            and set(changed) <= OWNER_CLIENT_FILES | CI_FILES | RUNBOOK_DOCS
            and all((root / path).is_file() for path in OWNER_CLIENT_TESTS)):
        # A host-only owner command retains native socket authentication,
        # admission, immutable SDK/context and first-welcome boundaries.
        return 'peer', sorted(set(OWNER_CLIENT_TESTS))
    if ('clusterctl/being_seed.py' in changed
            and set(changed) <= {'clusterctl/being_seed.py', 'clusterd/seed_ui.py', 'tests/test_being_seed.py'} | CI_FILES
            and all((root / path).is_file() for path in TRANSFER_TESTS)):
        # Intake/UI-only changes keep archive crypto, HTTP owners, context and
        # worker retry coverage without rebuilding unchanged recovery hosts.
        return 'portal', list(TRANSFER_TESTS)
    if ('support/being-seed-tools/tools/export_being.py' in changed
            and set(changed) <= EXPORT_FILES | CI_FILES
            and all((root / path).is_file() for path in EXPORT_TESTS)):
        return 'portal', list(EXPORT_TESTS)
    if (set(changed) & {'clusterctl/onboarding_welcome.py', 'tests/test_onboarding_welcome.py'}
            and set(changed) <= WELCOME_FILES | CI_FILES
            and all((root / path).is_file() for path in WELCOME_TESTS)):
        return 'welcome', list(WELCOME_TESTS)
    if set(changed) <= ACCOUNT_FILES | CI_FILES and all((root / path).is_file() for path in ACCOUNT_TESTS):
        return 'account', list(ACCOUNT_TESTS)
    if set(changed) <= PEER_FILES | CI_FILES and all((root / path).is_file() for path in PEER_TESTS):
        # Host-only peer coordination retains signed Source, receiving
        # admission/selection and owner separation. Guest assets, snapshots,
        # authority storage and dependency changes retain broader coverage.
        return 'peer', list(PEER_TESTS)
    if (set(changed) <= PEER_TOOL_FILES | PEER_FILES | CI_FILES
            and all((root / path).is_file() for path in PEER_TOOL_TESTS)):
        # A maintained tool successor keeps the SDK and all context assets.
        # Qualify custody/acceptance, original native services, installed tool
        # integrity and local identity export; dependency changes stay full.
        return 'peer', list(PEER_TOOL_TESTS)
    if (set(changed) & {'clusterctl/onboarding_local_body.py', 'tools/export_local_matrix_identity.py',
                       'tests/test_onboarding_local_body.py'}
            and set(changed) <= PORTAL_FILES | CI_FILES
            and all((root / path).is_file() for path in PORTAL_TESTS)):
        # This owner-intake change still exercises all shared HTTP, access,
        # owner and human-approval contracts. It changes no Incus/admission,
        # guest runtime, provider execution or native body lifecycle code.
        return 'portal', list(PORTAL_TESTS)
    if (set(changed) <= APPROVAL_FILES | CI_FILES
            and all((root / path).is_file() for path in APPROVAL_TESTS)):
        return 'approval', list(APPROVAL_TESTS)
    def onboarding(path):
        return (path in ONBOARDING_FILES or path in CI_FILES
                or re.fullmatch(r'(?:clusterctl/onboarding_|tests/test_onboarding)[A-Za-z0-9_]*\.py', path))
    if all(onboarding(path) for path in changed):
        # Resolve enumeration relative to the supplied checkout, not the caller.
        tests = [p.relative_to(root).as_posix() for p in sorted(root.joinpath('tests').glob('test_onboarding*.py'))]
        if (tests and all(re.fullmatch(r'tests/test_onboarding[A-Za-z0-9_]*\.py', path) for path in tests)
                and all((root / path).is_file() for path in ONBOARDING_CONTRACTS)):
            return 'onboarding', sorted(set(tests) | set(ONBOARDING_CONTRACTS))
    return 'full', ['tests']


SDK_PIN_TESTS = ('tests/test_onboarding_sdk.py', 'tests/test_matrix_host.py',
    'tests/test_matrix_status.py', 'tests/test_onboarding_group.py',
    'tests/test_clusterd.py::test_ontology_read_routes',
    'tests/test_onboarding_peer.py::test_tool_capture_requires_the_exact_upstream_bytes',
    'tests/test_ci_scope.py', 'tests/test_ci_workflow.py')


def sdk_pin_only(root: Path, base: str, changed: list[str]) -> bool:
    """Narrow repeated qualification only when executable changes are pin literals.

    File names alone cannot prove this. Any altered function, import, schema or
    dependency other than the exact Matrix commit retains the full SDK profile.
    """
    pins = {'requirements-weave.txt', 'clusterctl/onboarding_sdk.py',
            'clusterctl/matrix_host.py'}
    allowed = pins | CI_FILES | {'RESUME.md', 'support/matrix-onboarding/PROVENANCE.json',
                                 'tests/test_clusterd.py'}
    if not pins <= set(changed) or not set(changed) <= allowed:
        return False
    return (sdk_pin_files_only(root, base, pins)
            and all((root / path.split('::', 1)[0]).is_file() for path in SDK_PIN_TESTS))


def sdk_pin_files_only(root: Path, base: str, pins: set[str]) -> bool:
    """Prove only the selected detached files contain pin-literal changes."""
    if not pins or not pins <= {'requirements-weave.txt', 'clusterctl/onboarding_sdk.py', 'clusterctl/matrix_host.py'}:
        return False
    for name in sorted(pins):
        before = subprocess.run(['git', 'show', base + ':' + name], cwd=root,
                                 capture_output=True, check=False)
        if before.returncode:
            return False
        try:
            original, current = before.stdout.decode(), (root / name).read_text()
        except (OSError, UnicodeError):
            return False
        if name == 'requirements-weave.txt':
            pattern = r'(?m)(^daimon-matrix @ git\+https://github\.com/AlterMundi/daimon-matrix\.git@)[0-9a-f]{40}$'
        else:
            variable = 'MATRIX_COMMIT' if name.endswith('onboarding_sdk.py') else 'MATRIX_CONTRACT_COMMIT'
            pattern = r'(?m)(^' + variable + r' = )[\"\x27][0-9a-f]{40}[\"\x27]$'
        old, old_count = re.subn(pattern, r'\1<PIN>', original)
        new, new_count = re.subn(pattern, r'\1<PIN>', current)
        if old_count != 1 or new_count != 1 or old != new:
            return False
    return True


def sdk_pin_metadata_only(root: Path, base: str) -> bool:
    """Carry the same vendored tool while updating its installed-SDK record."""
    name = 'support/matrix-onboarding/PROVENANCE.json'
    before = subprocess.run(['git', 'show', base + ':' + name], cwd=root, capture_output=True, check=False)
    try:
        original = json.loads(before.stdout)
        current = json.loads((root / name).read_bytes())
        selected = re.search(r'(?m)^MATRIX_CONTRACT_COMMIT = [\"\x27]([0-9a-f]{40})[\"\x27]$',
            (root / 'clusterctl/matrix_host.py').read_text())
        return (before.returncode == 0 and selected is not None
                and current.get('installed_sdk_commit') == selected.group(1)
                and 'installed_sdk_commit' in original
                and current == {**original, 'installed_sdk_commit': current['installed_sdk_commit']})
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def scope_base(root: Path, base: str, head: str) -> str:
    """Scope a tested PR merge against its actual first parent.

    GitHub's event base can precede concurrent main merges. Include those in the
    tested tree, but do not misclassify their already-qualified files as PR edits.
    Trust the merge parent only when its other parent is the event's exact head.
    """
    if not re.fullmatch(r'[0-9a-f]{40}', head):
        return base
    result = subprocess.run(['git', 'rev-list', '--parents', '-n', '1', 'HEAD'],
                             cwd=root, capture_output=True, check=False)
    parts = result.stdout.decode().split() if result.returncode == 0 else []
    if len(parts) == 3 and parts[2] == head and re.fullmatch(r'[0-9a-f]{40}', parts[1]):
        return parts[1]
    return base


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', default='')
    parser.add_argument('--head', default='')
    parser.add_argument('--full', action='store_true')
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    base = scope_base(root, args.base, args.head)
    changed = []
    if not args.full and re.fullmatch(r'[0-9a-f]{40}', base):
        result = subprocess.run(['git', 'diff', '--name-only', '-z', base, 'HEAD'],
                                cwd=root, capture_output=True, check=False)
        if result.returncode == 0:
            changed = result.stdout.decode().rstrip('\0').split('\0') if result.stdout else []
    profile, tests = select(changed, root, base=base)
    if profile == 'sdk' and sdk_pin_only(root, base, changed):
        # Retain prior unchanged authority/custody/receiving qualification.
        tests = list(SDK_PIN_TESTS)
    print(json.dumps({'profile': profile, 'tests': tests, 'changed': changed}))
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('profile=' + profile + '\n')
            stream.write('pytest_args=' + ' '.join(tests) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
