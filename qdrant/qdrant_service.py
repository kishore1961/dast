## qdrant|_service.py

from qdrant_client import QdrantClient
from qdrant_client.models import (
    VectorParams,
    Distance,
    PointStruct,
    PayloadSchemaType
)
from sentence_transformers import SentenceTransformer
from typing import Dict, List, Any
import logging
import qdrant.config as config

# ------------------ SETUP ------------------

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

client = QdrantClient(
    url=config.QDRANT_URL,
    api_key=config.QDRANT_API_KEY
)

model = SentenceTransformer("all-MiniLM-L6-v2")
VECTOR_SIZE = 384


# ------------------ EMBEDDING ------------------

def create_embedding(value: Any) -> List[float]:
    """
    Converts any value into a vector by stringifying it
    """
    text = str(value)
    return model.encode(text).tolist()


# ------------------ COLLECTION ------------------

def create_collection_if_not_exists():
    """
    Creates collection with named vectors and payload indexes
    """
    try:
        collections = client.get_collections().collections
        
        if any(c.name == config.COLLECTION_NAME for c in collections):
            logger.info(f"Collection '{config.COLLECTION_NAME}' already exists. Skipping creation.")
            return True

        # Create vectors config
        vectors_config = {
            name: VectorParams(
                size=VECTOR_SIZE,
                distance=Distance.COSINE
            )
            for name in config.VECTOR_KEYS
        }

        client.create_collection(
            collection_name=config.COLLECTION_NAME,
            vectors_config=vectors_config
        )
        logger.info(f"Collection '{config.COLLECTION_NAME}' created")

        # Create payload indexes
        for key in config.INDEX_KEYS:
            try:
                client.create_payload_index(
                    collection_name=config.COLLECTION_NAME,
                    field_name=key,
                    field_schema=PayloadSchemaType.KEYWORD
                )
                logger.info(f"Index created for '{key}'")
            except Exception as e:
                logger.warning(f"Index skipped for '{key}': {e}")

        return True

    except Exception as e:
        logger.error(f"Failed to create collection: {e}")
        return False


def insert_record(record: Dict[str, Any], record_id: int) -> bool:
    """
    Inserts ONE record into Qdrant
    """
    try:
        # Build vectors
        vectors = {}
        for key in config.VECTOR_KEYS:
            if key not in record:
                logger.warning(f"Vector key '{key}' missing in record, skipping key")
                continue
            vectors[key] = create_embedding(record[key])

        # Build payload
        payload = {}
        for key in config.PAYLOAD_KEYS:
            if key in record:
                payload[key] = record[key]

        point = PointStruct(
            id=record_id,
            vector=vectors,
            payload=payload
        )

        client.upsert(
            collection_name=config.COLLECTION_NAME,
            points=[point]
        )

        logger.info(f"Inserted record ID: {record_id}")
        return True

    except Exception as e:
        logger.error(f"Failed to insert record ID {record_id}: {e}")
        return False


def insert_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Inserts multiple records in batches
    Returns summary of success/failure
    """
    total = len(records)
    success_count = 0
    failed_ids = []

    for i in range(0, total, config.BATCH_SIZE):
        batch = records[i:i + config.BATCH_SIZE]
        points = []

        for j, record in enumerate(batch):
            record_id = i + j
            try:
                # Build vectors
                vectors = {}
                for key in config.VECTOR_KEYS:
                    if key not in record:
                        logger.warning(f"Vector key '{key}' missing in record {record_id}")
                        continue
                    vectors[key] = create_embedding(record[key])

                # Build payload
                payload = {}
                for key in config.PAYLOAD_KEYS:
                    if key in record:
                        payload[key] = record[key]

                point = PointStruct(
                    id=record_id,
                    vector=vectors,
                    payload=payload
                )
                points.append(point)

            except Exception as e:
                logger.error(f"Failed to build record {record_id}: {e}")
                failed_ids.append(record_id)

        # Upsert batch
        if points:
            try:
                client.upsert(
                    collection_name=config.COLLECTION_NAME,
                    points=points
                )
                success_count += len(points)
                logger.info(f"Inserted batch: {i} to {i + len(points) - 1}")
            except Exception as e:
                logger.error(f"Failed to upsert batch starting at {i}: {e}")
                failed_ids.extend([i + k for k in range(len(points))])

    return {
        "total": total,
        "success": success_count,
        "failed": len(failed_ids),
        "failed_ids": failed_ids
    }

def delete_collection(collection_name: str) -> bool:
    """
    Delete entire collection
    """
    try:
        client.delete_collection(collection_name=collection_name)
        logger.info(f"Collection '{collection_name}' deleted")
        return True
    except Exception as e:
        logger.error(f"Failed to delete collection: {e}")
        return False

def list_collections() -> List[str]:
    """
    List all collection names
    """
    collections = client.get_collections().collections
    return [c.name for c in collections]