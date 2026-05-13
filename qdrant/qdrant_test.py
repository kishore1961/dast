## qdrant_test.py

from qdrant_client import QdrantClient
from qdrant_client.models import Filter, FieldCondition, MatchValue, MatchAny
from typing import Dict, List, Any, Optional
import pandas as pd
import logging
import qdrant.config as config

# ------------------ SETUP ------------------

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

client = QdrantClient(
    url=config.QDRANT_URL,
    api_key=config.QDRANT_API_KEY
)


# ------------------ FUNCTIONS ------------------

def get_collection_info() -> Dict[str, Any]:
    """
    Returns collection stats and configuration
    """
    try:
        collection = client.get_collection(config.COLLECTION_NAME)
        
        vector_names = list(collection.config.params.vectors.keys())
        
        info = {
            "name": config.COLLECTION_NAME,
            "points_count": collection.points_count,
            "vectors_count": collection.points_count * len(vector_names),  # calculated
            "vector_names": vector_names,
            "status": collection.status
        }
        
        return info
    
    except Exception as e:
        logger.error(f"Failed to get collection info: {e}")
        return {}

def get_record_by_id(record_id: int) -> Optional[Dict[str, Any]]:
    """
    Fetches single record by ID, returns payload only
    """
    try:
        result = client.retrieve(
            collection_name=config.COLLECTION_NAME,
            ids=[record_id],
            with_payload=True,
            with_vectors=False
        )
        
        if result:
            return result[0].payload
        return None
    
    except Exception as e:
        logger.error(f"Failed to get record {record_id}: {e}")
        return None


def get_all_records() -> List[Dict[str, Any]]:
    """
    Fetches all records, returns list of payloads
    """
    try:
        records = []
        offset = None
        limit = 100
        
        while True:
            result = client.scroll(
                collection_name=config.COLLECTION_NAME,
                limit=limit,
                offset=offset,
                with_payload=True,
                with_vectors=False
            )
            
            points, next_offset = result
            
            for point in points:
                payload = point.payload
                payload["_id"] = point.id  # Add ID for reference
                records.append(payload)
            
            if next_offset is None:
                break
            offset = next_offset
        
        return records
    
    except Exception as e:
        logger.error(f"Failed to get all records: {e}")
        return []


def filter_records(filters: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Fetches records matching filters
    
    Supports:
    - String match: {"name": "FFuF"}
    - Array contains: {"input_types": "url"}
    - Multiple filters: {"name": "FFuF", "attack_class": "A01..."}
    """
    try:
        conditions = []
        
        for key, value in filters.items():
            condition = FieldCondition(
                key=key,
                match=MatchValue(value=value)
            )
            conditions.append(condition)
        
        qdrant_filter = Filter(must=conditions)
        
        # Pagination loop
        records = []
        offset = None
        limit = 100
        
        while True:
            result = client.scroll(
                collection_name=config.COLLECTION_NAME,
                scroll_filter=qdrant_filter,
                limit=limit,
                offset=offset,
                with_payload=True,
                with_vectors=False
            )
            
            points, next_offset = result
            
            for point in points:
                payload = point.payload
                payload["_id"] = point.id
                records.append(payload)
            
            if next_offset is None:
                break
            offset = next_offset
        
        return records
    
    except Exception as e:
        logger.error(f"Failed to filter records: {e}")
        return []

# ------------------ COMPARISON HELPERS ------------------

def qdrant_to_dataframe(records: List[Dict[str, Any]]) -> pd.DataFrame:
    """
    Converts Qdrant records to DataFrame
    """
    return pd.DataFrame(records)


def compare_counts(original_data: List[Dict], qdrant_records: List[Dict]) -> Dict[str, Any]:
    """
    Compares record counts
    """
    return {
        "original_count": len(original_data),
        "qdrant_count": len(qdrant_records),
        "match": len(original_data) == len(qdrant_records)
    }


def compare_record(original: Dict, qdrant_record: Dict, keys: List[str]) -> Dict[str, Any]:
    """
    Compares specific keys between original and qdrant record
    """
    mismatches = []
    
    for key in keys:
        original_val = original.get(key)
        qdrant_val = qdrant_record.get(key)
        
        if original_val != qdrant_val:
            mismatches.append({
                "key": key,
                "original": original_val,
                "qdrant": qdrant_val
            })
    
    return {
        "match": len(mismatches) == 0,
        "mismatches": mismatches
    }