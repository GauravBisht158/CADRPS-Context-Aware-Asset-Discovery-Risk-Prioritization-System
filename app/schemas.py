"""Marshmallow schemas for serialization / validation."""
from app.extensions import ma
from app.models import Asset, Port, Finding, Recommendation, ScanJob


class PortSchema(ma.SQLAlchemyAutoSchema):
    class Meta:
        model = Port
        include_fk = True
        load_instance = True


class FindingSchema(ma.SQLAlchemyAutoSchema):
    class Meta:
        model = Finding
        include_fk = True
        load_instance = True


class AssetSchema(ma.SQLAlchemyAutoSchema):
    open_ports = ma.Nested(PortSchema, many=True, dump_only=True)
    findings = ma.Nested(FindingSchema, many=True, dump_only=True)

    class Meta:
        model = Asset
        include_relationships = True
        load_instance = True


class AssetSummarySchema(ma.SQLAlchemyAutoSchema):
    """Lighter schema without nested relations (for list views)."""
    class Meta:
        model = Asset
        load_instance = True
        exclude = ("findings", "open_ports")


class RecommendationSchema(ma.SQLAlchemyAutoSchema):
    class Meta:
        model = Recommendation
        load_instance = True


class ScanJobSchema(ma.SQLAlchemyAutoSchema):
    class Meta:
        model = ScanJob
        load_instance = True


# Singleton instances
port_schema = PortSchema()
ports_schema = PortSchema(many=True)
finding_schema = FindingSchema()
findings_schema = FindingSchema(many=True)
asset_schema = AssetSchema()
assets_schema = AssetSchema(many=True)
asset_summary_schema = AssetSummarySchema()
assets_summary_schema = AssetSummarySchema(many=True)
recommendation_schema = RecommendationSchema()
recommendations_schema = RecommendationSchema(many=True)
scan_job_schema = ScanJobSchema()
scan_jobs_schema = ScanJobSchema(many=True)
