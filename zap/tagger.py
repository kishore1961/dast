
## tagger.py

import json
from urllib.parse import urlparse, unquote
from copy import deepcopy


def clean_url(url):
    """Remove attack payload from URL"""
    if not url:
        return ""
    url = url.split('#')[0]
    parsed = urlparse(url)
    clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    if parsed.query:
        clean += f"?{parsed.query}"
    return clean


def normalize_url(url):
    """Normalize URL for comparison"""
    if not url:
        return ""
    normalized = unquote(url)
    normalized = normalized.rstrip('/')
    return normalized


def get_base_url(url):
    """Extract base URL without query parameters"""
    if not url:
        return ""
    url = url.split('#')[0]
    url = url.split('?')[0]
    return url


def match_urls(alert_url, surface_url):
    """Check if alert URL matches surface URL"""
    alert_normalized = normalize_url(get_base_url(alert_url))
    surface_normalized = normalize_url(get_base_url(surface_url))
    return alert_normalized == surface_normalized


def detect_surface_categories(attack_surfaces):
    """Dynamically detect surface categories and their URL/method fields"""
    categories = []

    url_field_priority = [
        'action_full', 'base_url', 'url', 'source_url',
        'from_url', 'target_url', 'endpoint', 'href', 'link'
    ]

    for category, category_data in attack_surfaces.items():
        if not isinstance(category_data, list) or len(category_data) == 0:
            continue

        sample = category_data[0]
        if not isinstance(sample, dict):
            continue

        url_field = None
        for field in url_field_priority:
            if field in sample:
                value = sample[field]
                if isinstance(value, str) and (value.startswith('http') or value.startswith('/')):
                    url_field = field
                    break

        method_field = None
        if 'method' in sample:
            value = sample['method']
            if isinstance(value, str) and value.upper() in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']:
                method_field = 'method'

        if url_field:
            categories.append((category, url_field, method_field))

    return categories


def get_surface_urls(surface, primary_url_field):
    """Get all URL fields from a surface for matching"""
    urls = []

    if primary_url_field and primary_url_field in surface:
        urls.append(surface[primary_url_field])

    other_url_fields = ['url', 'source_url', 'base_url', 'action_full', 'from_url']
    for field in other_url_fields:
        if field in surface and field != primary_url_field:
            value = surface[field]
            if isinstance(value, str) and value and value not in urls:
                urls.append(value)

    return urls


def tag_alerts_to_surfaces(attack_surfaces, alerts):
    """Tag alerts to their respective attack surfaces"""
    tagged_surfaces = deepcopy(attack_surfaces)
    total_alerts = len(alerts)
    tagged_alerts = set()

    surface_categories = detect_surface_categories(tagged_surfaces)

    print(f"\nDetected {len(surface_categories)} taggable categories:")
    for cat, url_field, method_field in surface_categories:
        method_info = f"method: '{method_field}'" if method_field else "no method field"
        print(f"  - {cat}: url: '{url_field}', {method_info}")
    print()

    for category, url_field, method_field in surface_categories:
        if category not in tagged_surfaces:
            continue

        for surface in tagged_surfaces[category]:
            if not isinstance(surface, dict):
                continue

            if 'alerts' not in surface:
                surface['alerts'] = []

            surface_urls = get_surface_urls(surface, url_field)

            surface_method = None
            if method_field and method_field in surface:
                surface_method = surface[method_field].upper()

            for alert in alerts:
                alert_url = alert.get('url', '')
                alert_method = alert.get('method', '').upper()
                alert_id = alert.get('id', '')

                clean_alert_url = clean_url(alert_url)

                url_matched = False
                for surf_url in surface_urls:
                    if match_urls(clean_alert_url, surf_url):
                        url_matched = True
                        break

                if url_matched:
                    should_tag = False

                    if method_field is None:
                        should_tag = True
                    elif surface_method:
                        if alert_method == surface_method:
                            should_tag = True
                    else:
                        should_tag = True

                    if should_tag and alert not in surface['alerts']:
                        surface['alerts'].append(alert)
                        tagged_alerts.add(alert_id)

            if not surface['alerts']:
                del surface['alerts']

    return tagged_surfaces, total_alerts, len(tagged_alerts)


def find_untagged_alerts(alerts, tagged_surfaces):
    """Find alerts that weren't tagged to any surface"""
    tagged_ids = set()

    for category, category_data in tagged_surfaces.items():
        if isinstance(category_data, list):
            for surface in category_data:
                if isinstance(surface, dict) and 'alerts' in surface:
                    for alert in surface['alerts']:
                        tagged_ids.add(alert.get('id', ''))

    untagged = []
    for alert in alerts:
        if alert.get('id', '') not in tagged_ids:
            untagged.append(alert)

    return untagged


def extract_alerts_from_data(alerts_data):
    """Dynamically extract alerts from various JSON structures"""
    if isinstance(alerts_data, list):
        return alerts_data

    if isinstance(alerts_data, dict):
        alert_keywords = ['alerts', 'alert', 'vulnerabilities', 'findings', 'issues', 'results']

        for key in alerts_data:
            if key.lower() in alert_keywords:
                if isinstance(alerts_data[key], list):
                    return alerts_data[key]

        if 'site' in alerts_data:
            sites = alerts_data['site']
            if isinstance(sites, list) and len(sites) > 0:
                for site in sites:
                    if isinstance(site, dict) and 'alerts' in site:
                        return site['alerts']

        for key, value in alerts_data.items():
            if isinstance(value, list) and len(value) > 0:
                if isinstance(value[0], dict):
                    alert_fields = ['url', 'risk', 'alert', 'name', 'cweid', 'id']
                    if any(field in value[0] for field in alert_fields):
                        return value

    return []


def get_category_alert_count(tagged_surfaces):
    """Get alert count per category dynamically"""
    category_counts = []

    for category, category_data in tagged_surfaces.items():
        if category == 'untagged_alerts':
            continue
        if isinstance(category_data, list):
            alert_count = 0
            for surface in category_data:
                if isinstance(surface, dict) and 'alerts' in surface:
                    alert_count += len(surface['alerts'])
            if alert_count > 0:
                category_counts.append((category, alert_count))

    return sorted(category_counts, key=lambda x: -x[1])


def print_summary(total_alerts, tagged_count, untagged_alerts, tagged_surfaces):
    """Print summary statistics"""
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Total Alerts:    {total_alerts}")
    print(f"Tagged Alerts:   {tagged_count}")
    print(f"Untagged Alerts: {len(untagged_alerts)}")

    if total_alerts > 0:
        print(f"Tag Rate:        {(tagged_count / total_alerts * 100):.1f}%")
    else:
        print(f"Tag Rate:        N/A")

    print("=" * 60)

    category_counts = get_category_alert_count(tagged_surfaces)

    if category_counts:
        print("\nAlerts by Attack Surface Category:")
        print("-" * 40)
        for category, count in category_counts:
            print(f"  {category}: {count}")

    if untagged_alerts:
        print(f"\n  untagged_alerts: {len(untagged_alerts)}")
        print("\nUntagged Alert URLs:")
        display_count = min(10, len(untagged_alerts))
        for alert in untagged_alerts[:display_count]:
            clean = clean_url(alert.get('url', 'N/A'))
            method = alert.get('method', 'N/A')
            print(f"  - [{method}] {clean}")
        if len(untagged_alerts) > display_count:
            print(f"  ... and {len(untagged_alerts) - display_count} more")


def run_tagger(alerts_data, attack_surfaces_data):
    """
    Main entry point for tagger.
    Takes raw data, returns tagged surfaces with untagged alerts included.
    Also returns summary info.
    """
    alerts = extract_alerts_from_data(alerts_data)

    print(f"\nFound {len(alerts)} alerts to process")
    print(f"Found {len(attack_surfaces_data)} attack surface categories")

    print("\nTagging alerts to attack surfaces...")
    tagged_surfaces, total_alerts, tagged_count = tag_alerts_to_surfaces(
        attack_surfaces_data, alerts
    )

    untagged_alerts = find_untagged_alerts(alerts, tagged_surfaces)
    tagged_surfaces['untagged_alerts'] = untagged_alerts

    print_summary(total_alerts, tagged_count, untagged_alerts, tagged_surfaces)

    return tagged_surfaces
