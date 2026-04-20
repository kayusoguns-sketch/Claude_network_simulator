#!/usr/bin/env python3
"""Start the EDR Attack Simulator web interface."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import uvicorn

if __name__ == "__main__":
    print("=" * 50)
    print("  EDR Attack Simulator — Web Interface")
    print("  http://localhost:8000")
    print("  Press Ctrl+C to stop")
    print("=" * 50)
    uvicorn.run(
        "web.app:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level="info",
    )
