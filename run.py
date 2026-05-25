#!/usr/bin/env python3
"""Entry point for the SOC Automation Engine."""
from app import create_app, socketio

app = create_app()

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  🛡️  AI-Augmented SOC Automation Engine")
    print("  Running at: http://127.0.0.1:5000")
    print("  Default login — admin:admin123  |  analyst:analyst123")
    print("="*60 + "\n")
    socketio.run(app, host="0.0.0.0", port=5000, debug=True)
