"""initial schema

Revision ID: 93e489a89520
Revises: 
Create Date: 2026-12-07 00:52:01.324401

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '93e489a89520'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'assessments',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_code', sa.String(50), nullable=False, unique=True),
        sa.Column('name', sa.String(255), nullable=False),
        sa.Column('organization', sa.String(255), nullable=False),
        sa.Column('description', sa.Text, nullable=True),
        sa.Column('target_url', sa.String(2048), nullable=False),
        sa.Column('environment', sa.String(50), nullable=False, server_default='staging'),
        sa.Column('status', sa.String(50), nullable=False, server_default='pending'),
        sa.Column('scan_profile', sa.String(50), nullable=False, server_default='passive'),
        sa.Column('authorization_confirmed', sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column('scope_snapshot', sa.JSON, nullable=True),
        sa.Column('configuration_snapshot', sa.JSON, nullable=True),
        sa.Column('owasp_standards', sa.JSON, nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        'scope_entries',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('scope_type', sa.String(50), nullable=False),
        sa.Column('scope_value', sa.String(1024), nullable=False),
        sa.Column('is_allowed', sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column('description', sa.Text, nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_scope_entries_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'scan_jobs',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('module_name', sa.String(100), nullable=False),
        sa.Column('tool_name', sa.String(100), nullable=True),
        sa.Column('status', sa.String(50), nullable=False, server_default='pending'),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('duration_seconds', sa.Float, nullable=True),
        sa.Column('exit_code', sa.Integer, nullable=True),
        sa.Column('error_message', sa.Text, nullable=True),
        sa.Column('output_reference', sa.String(1024), nullable=True),
        sa.Column('configuration_snapshot', sa.JSON, nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_scan_jobs_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'assets',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('asset_type', sa.String(50), nullable=False),
        sa.Column('asset_value', sa.String(1024), nullable=False),
        sa.Column('parent_asset_id', sa.String(36), sa.ForeignKey('assets.id'), nullable=True),
        sa.Column('discovery_source', sa.String(100), nullable=True),
        sa.Column('confidence', sa.String(20), nullable=True),
        sa.Column('evidence', sa.Text, nullable=True),
        sa.Column('discovered_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_assets_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'endpoints',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('asset_id', sa.String(36), sa.ForeignKey('assets.id'), nullable=True),
        sa.Column('url', sa.String(2048), nullable=False),
        sa.Column('path', sa.String(2048), nullable=False),
        sa.Column('http_method', sa.String(10), nullable=False, server_default='GET'),
        sa.Column('parameters', sa.JSON, nullable=True),
        sa.Column('content_type', sa.String(255), nullable=True),
        sa.Column('authentication_required', sa.Boolean, nullable=True),
        sa.Column('discovery_source', sa.String(100), nullable=True),
        sa.Column('status_code', sa.Integer, nullable=True),
        sa.Column('discovered_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_endpoints_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'technologies',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('asset_id', sa.String(36), sa.ForeignKey('assets.id'), nullable=True),
        sa.Column('technology_name', sa.String(255), nullable=False),
        sa.Column('version', sa.String(100), nullable=True),
        sa.Column('detection_source', sa.String(100), nullable=True),
        sa.Column('confidence', sa.String(20), nullable=True),
        sa.Column('evidence', sa.Text, nullable=True),
        sa.Column('detected_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_technologies_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'findings',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('finding_code', sa.String(50), nullable=False),
        sa.Column('title', sa.String(512), nullable=False),
        sa.Column('description', sa.Text, nullable=True),
        sa.Column('vulnerability_type', sa.String(255), nullable=True),
        sa.Column('owasp_mappings', sa.JSON, nullable=True),
        sa.Column('cwe_ids', sa.JSON, nullable=True),
        sa.Column('cve_ids', sa.JSON, nullable=True),
        sa.Column('severity', sa.String(50), nullable=False, server_default='informational'),
        sa.Column('cvss_version', sa.String(10), nullable=True),
        sa.Column('cvss_score', sa.Float, nullable=True),
        sa.Column('cvss_vector', sa.String(512), nullable=True),
        sa.Column('likelihood', sa.String(50), nullable=True),
        sa.Column('confidence', sa.String(50), nullable=True),
        sa.Column('validation_status', sa.String(50), nullable=False, server_default='potential'),
        sa.Column('remediation_status', sa.String(50), nullable=False, server_default='open'),
        sa.Column('retest_status', sa.String(50), nullable=False, server_default='not_retested'),
        sa.Column('business_impact', sa.Text, nullable=True),
        sa.Column('technical_impact', sa.Text, nullable=True),
        sa.Column('root_cause', sa.Text, nullable=True),
        sa.Column('affected_asset', sa.String(1024), nullable=True),
        sa.Column('affected_endpoint', sa.String(2048), nullable=True),
        sa.Column('affected_parameter', sa.String(255), nullable=True),
        sa.Column('reproduction_steps', sa.Text, nullable=True),
        sa.Column('remediation_guidance', sa.Text, nullable=True),
        sa.Column('references', sa.JSON, nullable=True),
        sa.Column('discovered_by', sa.String(100), nullable=True),
        sa.Column('scanner_raw', sa.JSON, nullable=True),
        sa.Column('validation_notes', sa.Text, nullable=True),
        sa.Column('reviewer', sa.String(255), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('validated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Index('ix_findings_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'evidence',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('finding_id', sa.String(36), sa.ForeignKey('findings.id', ondelete='CASCADE'), nullable=False),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('evidence_type', sa.String(50), nullable=False),
        sa.Column('file_path', sa.String(1024), nullable=True),
        sa.Column('file_hash', sa.String(64), nullable=True),
        sa.Column('description', sa.Text, nullable=True),
        sa.Column('content', sa.Text, nullable=True),
        sa.Column('sanitized', sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_evidence_finding_id', 'finding_id'),
    )

    op.create_table(
        'remediations',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('finding_id', sa.String(36), sa.ForeignKey('findings.id', ondelete='CASCADE'), nullable=False, unique=True),
        sa.Column('recommendation', sa.Text, nullable=True),
        sa.Column('priority', sa.String(50), nullable=True),
        sa.Column('responsible_team', sa.String(255), nullable=True),
        sa.Column('target_date', sa.DateTime(timezone=True), nullable=True),
        sa.Column('status', sa.String(50), nullable=False, server_default='open'),
        sa.Column('notes', sa.Text, nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        'coverage_entries',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('standard', sa.String(100), nullable=False),
        sa.Column('standard_version', sa.String(20), nullable=False),
        sa.Column('category_id', sa.String(50), nullable=False),
        sa.Column('category_name', sa.String(255), nullable=False),
        sa.Column('coverage_status', sa.String(50), nullable=False, server_default='not_assessed'),
        sa.Column('testing_method', sa.String(255), nullable=True),
        sa.Column('notes', sa.Text, nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_coverage_entries_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'reports',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('report_code', sa.String(50), nullable=False),
        sa.Column('report_type', sa.String(50), nullable=False),
        sa.Column('report_version', sa.Integer, nullable=False, server_default='1'),
        sa.Column('file_path', sa.String(1024), nullable=True),
        sa.Column('file_hash', sa.String(64), nullable=True),
        sa.Column('generated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('generated_by', sa.String(255), nullable=True),
        sa.Column('status', sa.String(50), nullable=False, server_default='pending'),
        sa.Column('metadata', sa.JSON, nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_reports_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'activity_logs',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('assessment_id', sa.String(36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=True),
        sa.Column('job_id', sa.String(36), sa.ForeignKey('scan_jobs.id', ondelete='SET NULL'), nullable=True),
        sa.Column('event_type', sa.String(100), nullable=False),
        sa.Column('message', sa.Text, nullable=False),
        sa.Column('severity', sa.String(50), nullable=False, server_default='info'),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
        sa.Index('ix_activity_logs_assessment_id', 'assessment_id'),
    )

    op.create_table(
        'app_settings',
        sa.Column('key', sa.String(255), primary_key=True),
        sa.Column('value', sa.Text, nullable=True),
        sa.Column('description', sa.Text, nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table('app_settings')
    op.drop_table('activity_logs')
    op.drop_table('reports')
    op.drop_table('coverage_entries')
    op.drop_table('remediations')
    op.drop_table('evidence')
    op.drop_table('findings')
    op.drop_table('technologies')
    op.drop_table('endpoints')
    op.drop_table('assets')
    op.drop_table('scan_jobs')
    op.drop_table('scope_entries')
    op.drop_table('assessments')
