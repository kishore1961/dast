## test_main.py
from qdrant_test import (
    get_collection_info,
    get_record_by_id,
    get_all_records,
    filter_records,
    qdrant_to_dataframe,
    compare_counts,
    compare_record
)
import pandas as pd
import qdrant.config as config

import json
from pathlib import Path
from config import tools_data


data = tools_data()

def test_collection_info():
    """Test 1: Check collection setup"""
    print("\n" + "="*50)
    print("TEST 1: Collection Info")
    print("="*50)
    
    info = get_collection_info()
    print(f"Collection Name: {info.get('name')}")
    print(f"Points Count: {info.get('points_count')}")
    print(f"Vectors Count: {info.get('vectors_count')}")
    print(f"Vector Names: {info.get('vector_names')}")
    print(f"Status: {info.get('status')}")


def test_single_record():
    """Test 2: Check single record by ID"""
    print("\n" + "="*50)
    print("TEST 2: Single Record (ID: 0)")
    print("="*50)
    
    qdrant_record = get_record_by_id(0)
    original_record = data[0]
    
    if qdrant_record:
        result = compare_record(
            original=original_record,
            qdrant_record=qdrant_record,
            keys=config.PAYLOAD_KEYS
        )
        
        print(f"Match: {result['match']}")
        if not result['match']:
            print(f"Mismatches: {result['mismatches']}")
    else:
        print("Record not found!")


def test_all_records():
    """Test 3: Check all records count"""
    print("\n" + "="*50)
    print("TEST 3: All Records Count")
    print("="*50)
    
    qdrant_records = get_all_records()
    result = compare_counts(data, qdrant_records)
    
    print(f"Original Count: {result['original_count']}")
    print(f"Qdrant Count: {result['qdrant_count']}")
    print(f"Match: {result['match']}")


def test_filter_by_name():
    """Test 4: Filter by name"""
    print("\n" + "="*50)
    print("TEST 4: Filter by name='FFuF'")
    print("="*50)
    
    # Qdrant filter
    qdrant_results = filter_records({"name": "FFuF"})
    
    # Pandas filter
    df = pd.DataFrame(data)
    pandas_results = df[df["name"] == "FFuF"].to_dict("records")
    
    print(f"Qdrant Results: {len(qdrant_results)}")
    print(f"Pandas Results: {len(pandas_results)}")
    print(f"Match: {len(qdrant_results) == len(pandas_results)}")
    
    if qdrant_results:
        print(f"Found: {qdrant_results[0].get('name')}")


def test_filter_by_attack_class():
    """Test 5: Filter by attack_class"""
    print("\n" + "="*50)
    print("TEST 5: Filter by attack_class")
    print("="*50)
    
    attack_class = "A01 Broken Access Control"
    
    # Qdrant filter
    qdrant_results = filter_records({"attack_class": attack_class})
    
    # Pandas filter
    df = pd.DataFrame(data)
    pandas_results = df[df["attack_class"] == attack_class].to_dict("records")
    
    print(f"Qdrant Results: {len(qdrant_results)}")
    print(f"Pandas Results: {len(pandas_results)}")
    print(f"Match: {len(qdrant_results) == len(pandas_results)}")


def test_filter_by_input_type():
    """Test 6: Filter by input_types array"""
    print("\n" + "="*50)
    print("TEST 6: Filter by input_types contains 'url'")
    print("="*50)
    
    # Qdrant filter
    qdrant_results = filter_records({"input_types": "url"})
    
    # Pandas filter
    df = pd.DataFrame(data)
    pandas_results = df[df["input_types"].apply(lambda x: "url" in x)].to_dict("records")
    
    print(f"Qdrant Results: {len(qdrant_results)}")
    print(f"Pandas Results: {len(pandas_results)}")
    print(f"Match: {len(qdrant_results) == len(pandas_results)}")


def test_dataframe_comparison():
    """Test 7: Full DataFrame comparison"""
    print("\n" + "="*50)
    print("TEST 7: Full DataFrame Comparison")
    print("="*50)
    
    # Get all from Qdrant
    qdrant_records = get_all_records()
    qdrant_df = qdrant_to_dataframe(qdrant_records)
    
    # Original DataFrame
    original_df = pd.DataFrame(data)
    
    # Sort both by name for comparison
    qdrant_df_sorted = qdrant_df.sort_values("name").reset_index(drop=True)
    original_df_sorted = original_df.sort_values("name").reset_index(drop=True)
    
    # Compare columns
    print(f"Original columns: {list(original_df.columns)}")
    print(f"Qdrant columns: {[c for c in qdrant_df.columns if c != '_id']}")
    
    # Compare row count
    print(f"Original rows: {len(original_df)}")
    print(f"Qdrant rows: {len(qdrant_df)}")


def run_all_tests():
    """Run all tests"""
    test_collection_info()
    test_single_record()
    test_all_records()
    test_filter_by_name()
    test_filter_by_attack_class()
    test_filter_by_input_type()
    test_dataframe_comparison()
    
    print("\n" + "="*50)
    print("ALL TESTS COMPLETED")
    print("="*50)


if __name__ == "__main__":
    run_all_tests()