"""
CADRPS — Entry point.
Run with:  python run.py
"""
import os
from app import create_app

config_name = os.environ.get("FLASK_ENV", "development")
app = create_app(config_name)

if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  CADRPS — Context-Aware Asset Discovery")
    print("  & Risk Prioritization System")
    print("=" * 60)
    print(f"  Environment : {config_name}")
    print(f"  Server      : http://127.0.0.1:5000")
    print(f"  Health check: http://127.0.0.1:5000/api/health")
    print("=" * 60 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=True)
