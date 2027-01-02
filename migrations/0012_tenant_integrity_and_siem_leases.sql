-- Additive tenant-boundary enforcement and fenced SIEM delivery leases.
-- Existing rows are not rewritten; new inserts and updates must preserve tenant ownership.
-- Update triggers are limited to reference columns so normal telemetry/timestamps remain writable.
ALTER TABLE security_event_outbox ADD COLUMN lease_token TEXT;
CREATE INDEX security_event_outbox_pending_lease_idx
  ON security_event_outbox(status, locked_until, available_at)
  WHERE status = 'pending';

CREATE TRIGGER tenant_guard_sessions_active_org_insert
BEFORE INSERT ON sessions
WHEN (NEW.active_org_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.active_org_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:sessions_active_org'); END;

CREATE TRIGGER tenant_guard_sessions_active_org_update
BEFORE UPDATE OF user_id, active_org_id ON sessions
WHEN (NEW.active_org_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.active_org_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:sessions_active_org'); END;

CREATE TRIGGER tenant_guard_invitations_inviter_insert
BEFORE INSERT ON invitations
WHEN (NEW.invited_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.invited_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:invitations_inviter'); END;

CREATE TRIGGER tenant_guard_invitations_inviter_update
BEFORE UPDATE OF organization_id, invited_by ON invitations
WHEN (NEW.invited_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.invited_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:invitations_inviter'); END;

CREATE TRIGGER tenant_guard_assessments_creator_insert
BEFORE INSERT ON assessments
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:assessments_creator'); END;

CREATE TRIGGER tenant_guard_assessments_creator_update
BEFORE UPDATE OF organization_id, created_by ON assessments
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:assessments_creator'); END;

CREATE TRIGGER tenant_guard_audit_logs_actor_insert
BEFORE INSERT ON audit_logs
WHEN (NEW.organization_id IS NOT NULL AND NEW.event_type != 'organization.deleted' AND (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id))))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:audit_logs_actor'); END;

CREATE TRIGGER tenant_guard_audit_logs_actor_update
BEFORE UPDATE OF organization_id, actor_user_id ON audit_logs
WHEN (NEW.organization_id IS NOT NULL AND NEW.event_type != 'organization.deleted' AND (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id))))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:audit_logs_actor'); END;

CREATE TRIGGER tenant_guard_chat_conversations_user_insert
BEFORE INSERT ON chat_conversations
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:chat_conversations_user'); END;

CREATE TRIGGER tenant_guard_chat_conversations_user_update
BEFORE UPDATE OF organization_id, user_id ON chat_conversations
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:chat_conversations_user'); END;

CREATE TRIGGER tenant_guard_chat_messages_parent_insert
BEFORE INSERT ON chat_messages
WHEN (NOT EXISTS (SELECT 1 FROM chat_conversations c WHERE c.id = NEW.conversation_id AND c.organization_id = NEW.organization_id AND c.user_id = NEW.user_id) OR NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:chat_messages_parent'); END;

CREATE TRIGGER tenant_guard_chat_messages_parent_update
BEFORE UPDATE OF conversation_id, organization_id, user_id ON chat_messages
WHEN (NOT EXISTS (SELECT 1 FROM chat_conversations c WHERE c.id = NEW.conversation_id AND c.organization_id = NEW.organization_id AND c.user_id = NEW.user_id) OR NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:chat_messages_parent'); END;

CREATE TRIGGER tenant_guard_audit_archives_creator_insert
BEFORE INSERT ON audit_archives
WHEN (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:audit_archives_creator'); END;

CREATE TRIGGER tenant_guard_audit_archives_creator_update
BEFORE UPDATE OF organization_id, created_by ON audit_archives
WHEN (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:audit_archives_creator'); END;

CREATE TRIGGER tenant_guard_organization_transfer_guards_insert
BEFORE INSERT ON organization_transfer_guards
WHEN (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id) OR NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.target_user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_transfer_guards'); END;

CREATE TRIGGER tenant_guard_organization_transfer_guards_update
BEFORE UPDATE OF organization_id, actor_user_id, target_user_id ON organization_transfer_guards
WHEN (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id) OR NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.target_user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_transfer_guards'); END;

CREATE TRIGGER tenant_guard_organization_sso_configs_creator_insert
BEFORE INSERT ON organization_sso_configs
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_sso_configs_creator'); END;

CREATE TRIGGER tenant_guard_organization_sso_configs_creator_update
BEFORE UPDATE OF organization_id, created_by ON organization_sso_configs
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_sso_configs_creator'); END;

CREATE TRIGGER tenant_guard_organization_saml_configs_creator_insert
BEFORE INSERT ON organization_saml_configs
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_saml_configs_creator'); END;

CREATE TRIGGER tenant_guard_organization_saml_configs_creator_update
BEFORE UPDATE OF organization_id, created_by ON organization_saml_configs
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_saml_configs_creator'); END;

CREATE TRIGGER tenant_guard_sso_identities_user_insert
BEFORE INSERT ON sso_identities
WHEN (
  NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id)
  AND NOT EXISTS (SELECT 1 FROM organization_sso_configs c WHERE c.organization_id = NEW.organization_id AND c.enabled = 1 AND c.auto_provision = 1)
  AND NOT EXISTS (SELECT 1 FROM organization_saml_configs c WHERE c.organization_id = NEW.organization_id AND c.enabled = 1 AND c.auto_provision = 1)
  AND NOT EXISTS (SELECT 1 FROM invitations i WHERE i.organization_id = NEW.organization_id AND i.email = NEW.email AND i.accepted_at IS NULL AND i.expires_at > NEW.created_at)
)
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:sso_identities_user'); END;

CREATE TRIGGER tenant_guard_sso_identities_user_update
BEFORE UPDATE OF organization_id, user_id ON sso_identities
WHEN (
  NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id)
  AND NOT EXISTS (SELECT 1 FROM organization_sso_configs c WHERE c.organization_id = NEW.organization_id AND c.enabled = 1 AND c.auto_provision = 1)
  AND NOT EXISTS (SELECT 1 FROM organization_saml_configs c WHERE c.organization_id = NEW.organization_id AND c.enabled = 1 AND c.auto_provision = 1)
  AND NOT EXISTS (SELECT 1 FROM invitations i WHERE i.organization_id = NEW.organization_id AND i.email = NEW.email AND i.accepted_at IS NULL AND i.expires_at > NEW.created_at)
)
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:sso_identities_user'); END;

CREATE TRIGGER tenant_guard_api_keys_creator_insert
BEFORE INSERT ON api_keys
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:api_keys_creator'); END;

CREATE TRIGGER tenant_guard_api_keys_creator_update
BEFORE UPDATE OF organization_id, created_by ON api_keys
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:api_keys_creator'); END;

CREATE TRIGGER tenant_guard_scim_tokens_creator_insert
BEFORE INSERT ON scim_tokens
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:scim_tokens_creator'); END;

CREATE TRIGGER tenant_guard_scim_tokens_creator_update
BEFORE UPDATE OF organization_id, created_by ON scim_tokens
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:scim_tokens_creator'); END;

CREATE TRIGGER tenant_guard_scim_identities_user_insert
BEFORE INSERT ON scim_identities
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:scim_identities_user'); END;

CREATE TRIGGER tenant_guard_scim_identities_user_update
BEFORE UPDATE OF organization_id, user_id ON scim_identities
WHEN (NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.user_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:scim_identities_user'); END;

CREATE TRIGGER tenant_guard_security_event_outbox_tenant_insert
BEFORE INSERT ON security_event_outbox
WHEN (NEW.organization_id IS NOT NULL AND NEW.event_type != 'organization.deleted' AND (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id))))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:security_event_outbox_tenant'); END;

CREATE TRIGGER tenant_guard_security_event_outbox_tenant_update
BEFORE UPDATE OF organization_id, actor_user_id ON security_event_outbox
WHEN (NEW.organization_id IS NOT NULL AND NEW.event_type != 'organization.deleted' AND (NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id))))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:security_event_outbox_tenant'); END;

CREATE TRIGGER tenant_guard_organization_siem_webhooks_creator_insert
BEFORE INSERT ON organization_siem_webhooks
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_siem_webhooks_creator'); END;

CREATE TRIGGER tenant_guard_organization_siem_webhooks_creator_update
BEFORE UPDATE OF organization_id, created_by ON organization_siem_webhooks
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_siem_webhooks_creator'); END;

CREATE TRIGGER tenant_guard_organization_contracts_creator_insert
BEFORE INSERT ON organization_contracts
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_contracts_creator'); END;

CREATE TRIGGER tenant_guard_organization_contracts_creator_update
BEFORE UPDATE OF organization_id, created_by ON organization_contracts
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:organization_contracts_creator'); END;

CREATE TRIGGER tenant_guard_scim_group_role_mappings_creator_insert
BEFORE INSERT ON scim_group_role_mappings
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:scim_group_role_mappings_creator'); END;

CREATE TRIGGER tenant_guard_scim_group_role_mappings_creator_update
BEFORE UPDATE OF organization_id, created_by ON scim_group_role_mappings
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:scim_group_role_mappings_creator'); END;

CREATE TRIGGER tenant_guard_monitoring_assets_creator_insert
BEFORE INSERT ON monitoring_assets
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:monitoring_assets_creator'); END;

CREATE TRIGGER tenant_guard_monitoring_assets_creator_update
BEFORE UPDATE OF organization_id, created_by ON monitoring_assets
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:monitoring_assets_creator'); END;

CREATE TRIGGER tenant_guard_monitoring_incidents_related_rows_insert
BEFORE INSERT ON monitoring_incidents
WHEN ((NEW.last_observation_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM monitoring_observations o WHERE o.id = NEW.last_observation_id AND o.organization_id = NEW.organization_id AND o.asset_id = NEW.asset_id)) OR (NEW.acknowledged_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.acknowledged_by)) OR (NEW.resolved_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.resolved_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:monitoring_incidents_related_rows'); END;

CREATE TRIGGER tenant_guard_monitoring_incidents_related_rows_update
BEFORE UPDATE OF organization_id, asset_id, last_observation_id, acknowledged_by, resolved_by ON monitoring_incidents
WHEN ((NEW.last_observation_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM monitoring_observations o WHERE o.id = NEW.last_observation_id AND o.organization_id = NEW.organization_id AND o.asset_id = NEW.asset_id)) OR (NEW.acknowledged_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.acknowledged_by)) OR (NEW.resolved_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.resolved_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:monitoring_incidents_related_rows'); END;

CREATE TRIGGER tenant_guard_monitoring_incident_history_parent_insert
BEFORE INSERT ON monitoring_incident_history
WHEN (NOT EXISTS (SELECT 1 FROM monitoring_incidents i WHERE i.id = NEW.incident_id AND i.organization_id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:monitoring_incident_history_parent'); END;

CREATE TRIGGER tenant_guard_monitoring_incident_history_parent_update
BEFORE UPDATE OF organization_id, incident_id, actor_user_id ON monitoring_incident_history
WHEN (NOT EXISTS (SELECT 1 FROM monitoring_incidents i WHERE i.id = NEW.incident_id AND i.organization_id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:monitoring_incident_history_parent'); END;

CREATE TRIGGER tenant_guard_ai_assets_creator_insert
BEFORE INSERT ON ai_assets
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_assets_creator'); END;

CREATE TRIGGER tenant_guard_ai_assets_creator_update
BEFORE UPDATE OF organization_id, created_by ON ai_assets
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_assets_creator'); END;

CREATE TRIGGER tenant_guard_ai_mcp_servers_members_insert
BEFORE INSERT ON ai_mcp_servers
WHEN ((NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by)) OR (NEW.approved_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.approved_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_mcp_servers_members'); END;

CREATE TRIGGER tenant_guard_ai_mcp_servers_members_update
BEFORE UPDATE OF organization_id, created_by, approved_by ON ai_mcp_servers
WHEN ((NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by)) OR (NEW.approved_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.approved_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_mcp_servers_members'); END;

CREATE TRIGGER tenant_guard_ai_traces_asset_insert
BEFORE INSERT ON ai_traces
WHEN (NEW.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.asset_id AND a.organization_id = NEW.organization_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_traces_asset'); END;

CREATE TRIGGER tenant_guard_ai_traces_asset_update
BEFORE UPDATE OF organization_id, asset_id ON ai_traces
WHEN (NEW.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.asset_id AND a.organization_id = NEW.organization_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_traces_asset'); END;

CREATE TRIGGER tenant_guard_ai_inspections_asset_insert
BEFORE INSERT ON ai_inspections
WHEN (NEW.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.asset_id AND a.organization_id = NEW.organization_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_inspections_asset'); END;

CREATE TRIGGER tenant_guard_ai_inspections_asset_update
BEFORE UPDATE OF organization_id, asset_id ON ai_inspections
WHEN (NEW.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.asset_id AND a.organization_id = NEW.organization_id))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_inspections_asset'); END;

CREATE TRIGGER tenant_guard_ai_policies_creator_insert
BEFORE INSERT ON ai_policies
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_policies_creator'); END;

CREATE TRIGGER tenant_guard_ai_policies_creator_update
BEFORE UPDATE OF organization_id, created_by ON ai_policies
WHEN (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_policies_creator'); END;

CREATE TRIGGER tenant_guard_ai_incidents_related_rows_insert
BEFORE INSERT ON ai_incidents
WHEN ((NEW.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.asset_id AND a.organization_id = NEW.organization_id)) OR (NEW.assignee_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.assignee_user_id)) OR (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_incidents_related_rows'); END;

CREATE TRIGGER tenant_guard_ai_incidents_related_rows_update
BEFORE UPDATE OF organization_id, asset_id, assignee_user_id, created_by ON ai_incidents
WHEN ((NEW.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.asset_id AND a.organization_id = NEW.organization_id)) OR (NEW.assignee_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.assignee_user_id)) OR (NEW.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.created_by)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_incidents_related_rows'); END;

CREATE TRIGGER tenant_guard_ai_incident_history_parent_insert
BEFORE INSERT ON ai_incident_history
WHEN (NOT EXISTS (SELECT 1 FROM ai_incidents i WHERE i.id = NEW.incident_id AND i.organization_id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_incident_history_parent'); END;

CREATE TRIGGER tenant_guard_ai_incident_history_parent_update
BEFORE UPDATE OF organization_id, incident_id, actor_user_id ON ai_incident_history
WHEN (NOT EXISTS (SELECT 1 FROM ai_incidents i WHERE i.id = NEW.incident_id AND i.organization_id = NEW.organization_id) OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.actor_user_id)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_incident_history_parent'); END;

CREATE TRIGGER tenant_guard_ai_gateway_config_authorizer_insert
BEFORE INSERT ON ai_gateway_config
WHEN (NEW.authorized_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.authorized_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_gateway_config_authorizer'); END;

CREATE TRIGGER tenant_guard_ai_gateway_config_authorizer_update
BEFORE UPDATE OF organization_id, authorized_by ON ai_gateway_config
WHEN (NEW.authorized_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.authorized_by))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_gateway_config_authorizer'); END;

CREATE TRIGGER tenant_guard_ai_enforcement_approvals_references_insert
BEFORE INSERT ON ai_enforcement_approvals
WHEN ((NEW.requested_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.requested_by)) OR (NEW.decided_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.decided_by)) OR (NEW.target_type = 'asset' AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.target_id AND a.organization_id = NEW.organization_id)) OR (NEW.target_type = 'trace' AND NOT EXISTS (SELECT 1 FROM ai_traces t WHERE t.id = NEW.target_id AND t.organization_id = NEW.organization_id)) OR (NEW.target_type = 'inspection' AND NOT EXISTS (SELECT 1 FROM ai_inspections i WHERE i.id = NEW.target_id AND i.organization_id = NEW.organization_id)) OR (NEW.target_type = 'incident' AND NOT EXISTS (SELECT 1 FROM ai_incidents i WHERE i.id = NEW.target_id AND i.organization_id = NEW.organization_id)) OR (NEW.target_type = 'mcp_server' AND NOT EXISTS (SELECT 1 FROM ai_mcp_servers s WHERE s.id = NEW.target_id AND s.organization_id = NEW.organization_id)) OR (NEW.target_type = 'policy' AND NOT EXISTS (SELECT 1 FROM ai_policies p WHERE p.id = NEW.target_id AND p.organization_id = NEW.organization_id)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_enforcement_approvals_references'); END;

CREATE TRIGGER tenant_guard_ai_enforcement_approvals_references_update
BEFORE UPDATE OF organization_id, target_type, target_id, requested_by, decided_by ON ai_enforcement_approvals
WHEN ((NEW.requested_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.requested_by)) OR (NEW.decided_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = NEW.organization_id AND m.user_id = NEW.decided_by)) OR (NEW.target_type = 'asset' AND NOT EXISTS (SELECT 1 FROM ai_assets a WHERE a.id = NEW.target_id AND a.organization_id = NEW.organization_id)) OR (NEW.target_type = 'trace' AND NOT EXISTS (SELECT 1 FROM ai_traces t WHERE t.id = NEW.target_id AND t.organization_id = NEW.organization_id)) OR (NEW.target_type = 'inspection' AND NOT EXISTS (SELECT 1 FROM ai_inspections i WHERE i.id = NEW.target_id AND i.organization_id = NEW.organization_id)) OR (NEW.target_type = 'incident' AND NOT EXISTS (SELECT 1 FROM ai_incidents i WHERE i.id = NEW.target_id AND i.organization_id = NEW.organization_id)) OR (NEW.target_type = 'mcp_server' AND NOT EXISTS (SELECT 1 FROM ai_mcp_servers s WHERE s.id = NEW.target_id AND s.organization_id = NEW.organization_id)) OR (NEW.target_type = 'policy' AND NOT EXISTS (SELECT 1 FROM ai_policies p WHERE p.id = NEW.target_id AND p.organization_id = NEW.organization_id)))
BEGIN SELECT RAISE(ABORT, 'tenant_mismatch:ai_enforcement_approvals_references'); END;

