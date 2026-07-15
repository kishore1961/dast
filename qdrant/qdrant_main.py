## qdrant_main.py

import json
from pathlib import Path
from qdrant.qdrant_service import create_collection_if_not_exists, insert_records, list_collections, delete_collection
from qdrant.config import tools_data


tools = tools_data()


def main():
    # Step 1: Create collection
    if not create_collection_if_not_exists():
        print("Failed to create collection. Exiting.")
        return

    # Step 2: Insert all records
    result = insert_records(tools)

    # Step 3: Print summary
    print(f"\n--- Insert Summary ---")
    print(f"Total: {result['total']}")
    print(f"Success: {result['success']}")
    print(f"Failed: {result['failed']}")
    if result['failed_ids']:
        print(f"Failed IDs: {result['failed_ids']}")


if __name__ == "__main__":
    collections = list_collections()
    for col in collections:
        delete_collection(collection_name=col)
        print(f"deleted {col} from the collection")
    
    main()