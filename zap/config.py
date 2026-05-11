
## config.py

import os
from dotenv import load_dotenv
import json
from pathlib import Path


load_dotenv(override=True)

QDRANT_URL = os.getenv("QDRANT_URL")
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY")
COLLECTION_NAME = os.getenv("COLLECTION_NAME", "tools")
BATCH_SIZE = int(os.getenv("BATCH_SIZE", 10))

# Parse comma-separated strings into lists
VECTOR_KEYS = [k.strip() for k in os.getenv("VECTOR_KEYS", "").split(",")]
PAYLOAD_KEYS = [k.strip() for k in os.getenv("PAYLOAD_KEYS", "").split(",")]
INDEX_KEYS = [k.strip() for k in os.getenv("INDEX_KEYS", "").split(",")]


def tools_data():
    data = []
    
    # Loop through AO1.json to AO10.json
    for i in range(1, 11):
        file_path = Path(f"data/AO{i}.json")
        
        if file_path.exists():
            with open(file_path, "r", encoding="utf-8") as f:
                tools = json.load(f)
                data.extend(tools.get("tools", []))
        else:
            print(f"Warning: {file_path} not found")
    
    return data

