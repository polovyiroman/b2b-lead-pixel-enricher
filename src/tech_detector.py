import asyncio
from collections import Counter
import json
import re
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

from .config import (
    AD_AND_ANALYTICS_SIGNATURES,
    CMS_HTML_ONLY_SIGNATURES,
    CONSENT_MODE_V2_GCD_REGEX,
    CONSENT_MODE_V2_GCS_REGEX,
    COOKIE_CONSENT_MARKERS,
    CSP_STRICT_SIGNATURES,
    EAA_ACCESSIBILITY_WIDGETS,
    ENTERPRISE_PIM_ERP_CMS_SIGNATURES,
    GA4_SCRIPT_SRC_REGEX,
    GA4_STRICT_10CHAR_REGEX,
    GA4_WIRE_REGEX,
    GOOGLE_ADS_REGEX,
    GTAG_CONFIG_GA4_REGEX,
    GTM_JSON_GA4_REGEX,
    LOGISTICS_AND_RETURNS_SIGNATURES,
    MAX_DISPLAY_GA4_IDS,
    MULTI_PART_TLDS,
    SAFE_DEMO_SCHEDULER_PATTERNS,
    SGTM_CUSTOM_LOADER_REGEX,
    SGTM_FIRST_PARTY_COLLECT_REGEX,
    is_valid_gtm_id,
)

HTTP_HEADERS_COMMENT_RE = re.compile(r'<!--\s*http_headers_json:\s*(\{.*?\})\s*-->', re.DOTALL)
PW_NET_REQ_COMMENT_RE = re.compile(r'<!--\s*pw_net_req:\s*(https?://[^\s>]+)\s*-->', re.IGNORECASE)
PW_XHR_REQ_COMMENT_RE = re.compile(
    r'<!--\s*pw_xhr_req:\s*([a-zA-Z0-9_-]+)\s+(https?://[^\s>]+)\s*-->',
    re.IGNORECASE,
)
PW_RUNTIME_SUMMARY_RE = re.compile(
    r'<!--\s*pw_runtime_summary:\s*(\{.*?\})\s*-->',
    re.DOTALL,
)

NON_STANDARD_FIRST_PARTY_TRACKING_PATH_RE = re.compile(
    r'(?:/g/collect|/j/collect|/r/collect|/collect(?:/|$|\?)|/sgtm/|/sst/|/gtm\.js|/gtag/js|'
    r'/mp/collect|/metrics/collect|/events/collect|/analytics/collect|/t/collect|/capi/|/fb-capi|/cdn-cgi/zaraz/)',
    re.IGNORECASE,
)

CLOUDFLARE_ZARAZ_RE = re.compile(
    r'(?:/cdn-cgi/zaraz/|zaraz\.track\(|window\.zaraz\b|__zarazContext)',
    re.IGNORECASE,
)

SHOPIFY_SHOP_DOMAIN_RE = re.compile(
    r'(?:Shopify\.shop\s*=\s*["\']|["\']shop["\']\s*:\s*["\'])([a-z0-9-]+\.myshopify\.com)["\']',
    re.IGNORECASE,
)

HREFLANG_FULL_LINK_RE = re.compile(
    r'<link[^>]+rel=["\']alternate["\'][^>]+hreflang=["\']([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)["\'][^>]+href=["\'](https?://[^"\']+)["\']|'
    r'<link[^>]+href=["\'](https?://[^"\']+)["\'][^>]+hreflang=["\']([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)["\']',
    re.IGNORECASE,
)

HREFLANG_FALLBACK_RE = re.compile(
    r'<link[^>]+rel=["\']alternate["\'][^>]+hreflang=["\']([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)["\']|'
    r'<link[^>]+hreflang=["\']([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)["\'][^>]+rel=["\']alternate["\']',
    re.IGNORECASE,
)

SGTM_SUBDOMAIN_PREFIXES: Tuple[str, ...] = (
    'sgtm', 'gtm', 'sst', 'metrics', 'analytics', 'tag', 'tags',
    'track', 'tracking', 'collect', 'data', 'stats', 'measure',
    'measurement', 'events', 'server-side', 'ss', 'stape', 'telemetry',
)

SGTM_STRICT_RUNTIME_PREFIXES: Set[str] = {
    'sgtm', 'sst', 'metrics', 'analytics', 'tracking', 'collect', 'measure', 'measurement', 'stape', 'server-side',
}

SGTM_TRANSPORT_URL_RE = re.compile(
    r'["\'](?:transport_url|server_container_url|sgtm_url)["\']\s*[:=]\s*["\'](https?://[^"\'\s<>]+)["\']',
    re.IGNORECASE,
)

ATS_HTML_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ('Greenhouse', re.compile(r'boards(?:-api)?\.greenhouse\.io/(?:v1/boards/)?([a-z0-9_-]+)', re.I)),
    ('Lever', re.compile(r'jobs\.lever\.co/([a-z0-9_-]+)', re.I)),
    ('Workable', re.compile(r'apply\.workable\.com/(?:api/v3/accounts/)?([a-z0-9_-]+)', re.I)),
    ('SmartRecruiters', re.compile(r'jobs\.smartrecruiters\.com/([a-z0-9_-]+)', re.I)),
    ('Personio', re.compile(r'([a-z0-9-]+)\.jobs\.personio\.(?:de|com)', re.I)),
    ('Teamtailor', re.compile(r'([a-z0-9-]+)\.teamtailor\.com', re.I)),
    ('Ashby', re.compile(r'jobs\.ashbyhq\.com/([a-z0-9_-]+)', re.I)),
)

MARKETING_DATA_JOB_RE = re.compile(
    r'\b(?:marketing|growth|performance|ppc|seo|crm|retention|e-?commerce|ecommerce|'
    r'digital|analytics|analyst|data|cro|conversion|paid\s+social|paid\s+search|'
    r'brand|content|маркетинг|аналітик|трафік|конверс)\b',
    re.IGNORECASE,
)

AGENCY_CREDIT_RE = re.compile(
    r'(?:розробка\s+(?:та\s+підтримка\s+)?сайту|створення\s+сайту|дизайн\s+та\s+розробка|'
    r'seo[\s\-]просування|просування\s+сайту|created\s+by|developed\s+by|designed\s+by|'
    r'website\s+by|site\s+by|built\s+by|digital\s+partner|realisierung|webdesign\s+by|'
    r'conception\s+et\s+réalisation|realizacja)\s*[:\-–—]?\s*'
    r'(?:<a[^>]*>)?([A-ZА-ЯІЇЄҐ0-9][A-Za-zА-Яа-яІЇЄҐіїєґ0-9\s.&\-]{2,42})(?:</a>)?',
    re.IGNORECASE,
)

AGENCY_CREDIT_NOISE = {
    'shopify', 'wordpress', 'webflow', 'wix', 'tilda', 'squarespace', 'magento',
    'woocommerce', 'shopware', 'prestashop', 'opencart', 'bitrix', 'horoshop',
    'cloudflare', 'vercel', 'netlify', 'aws', 'google', 'all rights reserved',
    'всі права захищено', 'все права защищены', 'cookie', 'privacy', 'terms',
}

KNOWN_AGENCY_SELF_BRANDS: Set[str] = {
    'netpeak', 'promodo', 'inweb', 'dept', 'deptagency', 'publicis', 'groupm', 'dentsu', 'jellyfish',
}

KNOWN_GTM_AGENCY_PATTERNS: Tuple[Tuple[re.Pattern, str, str], ...] = (
    (re.compile(r'\bnetpeak\b', re.IGNORECASE), 'netpeak', 'Netpeak Agency'),
    (re.compile(r'\bpromodo\b', re.IGNORECASE), 'promodo', 'Promodo Agency'),
    (re.compile(r'\binweb\b', re.IGNORECASE), 'inweb', 'Inweb Agency'),
    (re.compile(r'(?:\bdeptagency\b|\b(?:powered|created|built)\s+by\s+dept\b|\bby\s+dept\b|\bdept\s+agency\b)', re.IGNORECASE), 'dept', 'DEPT Agency'),
    (re.compile(r'\bpublicis\b', re.IGNORECASE), 'publicis', 'Publicis Media'),
    (re.compile(r'\bgroupm\b', re.IGNORECASE), 'groupm', 'GroupM'),
    (re.compile(r'\bdentsu\b', re.IGNORECASE), 'dentsu', 'Dentsu'),
    (re.compile(r'\bjellyfish\b', re.IGNORECASE), 'jellyfish', 'Jellyfish'),
)

COOKIE_TECH_SIGNATURES: Dict[str, str] = {
    'fpid': 'Server-Side GTM (sGTM)',
    '_ga': 'Google Analytics (GA4)',
    '_gcl_au': 'Google Ads Conversion',
    '_fbp': 'Meta Pixel',
    '_fbc': 'Meta Pixel',
    '_ttp': 'TikTok Pixel',
    'li_fat_id': 'LinkedIn Insight Tag',
    '_pin_unauth': 'Pinterest Tag',
    '_clck': 'Microsoft Clarity',
    '_clsk': 'Microsoft Clarity',
    '_hjsessionuser': 'Hotjar',
    'hubspotutk': 'HubSpot',
    '__kla_id': 'Klaviyo',
    'ajs_anonymous_id': 'Segment',
    'ajs_user_id': 'Segment',
    'amcv_': 'Adobe Analytics',
    'utag_main': 'Tealium',
    'amp_': 'Amplitude',
    'mp_': 'Mixpanel',
}

RUNTIME_NET_SIGNATURES: Dict[str, tuple[str, ...]] = {
    'Google Tag Manager': ('googletagmanager.com/gtm.js', '/gtm.js?id=gtm-'),
    'Google Analytics (GA4)': ('google-analytics.com/g/collect', 'analytics.google.com/g/collect', 'googletagmanager.com/gtag/js?id=g-', '/g/collect?'),
    'Google Ads Conversion': ('googleadservices.com', 'doubleclick.net/pagead', 'googletagmanager.com/gtag/js?id=aw-'),
    'Meta Pixel': ('connect.facebook.net', 'facebook.com/tr'),
    'TikTok Pixel': ('analytics.tiktok.com',),
    'LinkedIn Insight Tag': ('snap.licdn.com', 'px.ads.linkedin.com'),
    'Pinterest Tag': ('s.pinimg.com/ct/', 'ct.pinterest.com'),
    'Microsoft Clarity': ('clarity.ms/tag/', 'clarity.ms/collect'),
    'Hotjar': ('static.hotjar.com', 'script.hotjar.com'),
    'HubSpot': ('js.hs-scripts.com', 'js.hs-analytics.net'),
    'Klaviyo': ('static.klaviyo.com', 'a.klaviyo.com'),
    'Shopify': ('cdn.shopify.com',),
    'Adobe Analytics': ('assets.adobedtm.com', 'omtrdc.net', '/b/ss/'),
    'Segment': ('cdn.segment.com', 'api.segment.io', 'cdn.segment.io'),
    'Tealium': ('tags.tiqcdn.com', 'collect.tealiumiq.com'),
    'Amplitude': ('cdn.amplitude.com', 'api2.amplitude.com', 'api.eu.amplitude.com'),
    'Mixpanel': ('cdn.mxpnl.com', 'api-js.mixpanel.com', 'api-eu.mixpanel.com'),
    'Braze': ('js.appboycdn.com', 'sdk.iad-', 'sdk.fra-'),
    'Dynamic Yield': ('cdn.dynamicyield.com', 'cdn-eu.dynamicyield.com'),
    'Optimizely': ('cdn.optimizely.com', 'logx.optimizely.com'),
    'Salesforce Marketing Cloud': ('exacttarget.com', 'collect.igodigital.com'),
    'Server-Side GTM (sGTM)': ('/cdn-cgi/zaraz/',),
}

PAYMENT_GATEWAY_NAMES: Set[str] = {
    'Stripe', 'Adyen', 'Klarna', 'Billie', 'Mondu', 'Hokodo', 'Two',
    'Mollie', 'Braintree', 'Checkout.com', 'PayPal', 'Apple Pay', 'Google Pay',
}

PAYMENT_HTML_SIGNATURES: Dict[str, tuple[str, ...]] = {
    'Stripe': ('js.stripe.com', 'checkout.stripe.com'),
    'Adyen': ('checkoutshopper-live.adyen.com', 'adyen.com/hpp'),
    'Klarna': ('x.klarnacdn.net', 'js.klarna.com', 'klarna-payments'),
    'Mollie': ('js.mollie.com', 'checkout.mollie.com'),
    'Braintree': ('js.braintreegateway.com', 'braintree-api.com'),
    'Checkout.com': ('cdn.checkout.com',),
    'PayPal': ('paypal.com/sdk/js', 'paypalobjects.com/api/checkout'),
}

NON_MARTECH_INFRA_LABELS: Set[str] = {
    'Microsoft 365', 'Google Workspace', 'Cloudflare', 'Akamai', 'Fastly',
}

# v24.5 Жорстка ієрархія доказів (+ DNS та CSP allowlist)
EVIDENCE_TIER_RANK: Dict[str, int] = {
    'allowlisted_in_csp': 1,
    'DETECTED_IN_DNS': 2,
    'DETECTED_IN_HTML': 2,
    'CONFIGURED_IN_GTM': 3,
    'RUNTIME_NETWORK_VERIFIED': 4,
}

CONFIRMED_EVIDENCE_TIERS: Set[str] = {
    'RUNTIME_NETWORK_VERIFIED',
    'CONFIGURED_IN_GTM',
    'DETECTED_IN_HTML',
    'DETECTED_IN_DNS',
}

_ADS_RPC_SEMAPHORE = asyncio.Semaphore(2)
_ADS_RPC_LAST_CALL_MONO = 0.0
_ADS_RPC_MIN_INTERVAL_SEC = 0.35


def _extract_reg_domain_for_sgtm(page_url: str) -> str:
    host = (urlparse(page_url or '').hostname or '').lower().removeprefix('www.').strip('.')
    parts = [p for p in host.split('.') if p]
    if len(parts) < 2:
        return host
    last_two = f'{parts[-2]}.{parts[-1]}'
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return f'{parts[-3]}.{last_two}'
    return last_two


def append_external_tech_evidence(
    tech_info: Dict[str, Any],
    tech_name: str,
    tier: str,
    source: str,
    evidence_detail: str,
) -> None:
    """
    Гарантує відсутність «примарних» технологій: будь-яка платформа, додана з DNS
    (`DETECTED_IN_DNS`) або PIM/CMS (`DETECTED_IN_HTML`), синхронно записується в
    `detected_technologies_list`, `confirmed_martech_platforms`, `tech_verification_tiers`,
    `technology_evidence_json`, `technology_evidence` та `technology_evidence_summary`.
    """
    if not tech_name or not isinstance(tech_info, dict):
        return

    ev_map: Dict[str, Dict[str, str]] = {}
    raw_ev_json = tech_info.get('technology_evidence_json')
    if raw_ev_json:
        try:
            parsed = json.loads(raw_ev_json) if isinstance(raw_ev_json, str) else raw_ev_json
            if isinstance(parsed, dict):
                ev_map = parsed
        except Exception:
            ev_map = {}

    existing = ev_map.get(tech_name)
    if not existing or EVIDENCE_TIER_RANK.get(tier, 0) > EVIDENCE_TIER_RANK.get(existing.get('verification_tier', ''), 0):
        ev_map[tech_name] = {
            'verification_tier': tier,
            'source': source,
            'evidence': str(evidence_detail or '')[:220],
        }

    tiers = tech_info.setdefault('tech_verification_tiers', {})
    eff_tier = ev_map[tech_name]['verification_tier']
    tiers[tech_name] = eff_tier

    det_list = tech_info.setdefault('detected_technologies_list', [])
    if tech_name not in det_list:
        det_list.append(tech_name)
        det_list.sort()

    if eff_tier in CONFIRMED_EVIDENCE_TIERS and tech_name not in NON_MARTECH_INFRA_LABELS:
        conf_list = tech_info.setdefault('confirmed_martech_platforms', [])
        if tech_name not in conf_list:
            conf_list.append(tech_name)
            conf_list.sort()

    tech_info['technology_evidence_json'] = json.dumps(ev_map, ensure_ascii=False) if ev_map else None
    evidence_lines = [
        f"{t} [{info['verification_tier']}]: {info['evidence']}"
        for t, info in sorted(ev_map.items())
    ]
    summary_parts = [
        f"{t} ({info['verification_tier']})"
        for t, info in sorted(ev_map.items())[:8]
    ]
    tech_info['technology_evidence'] = ' | '.join(evidence_lines) if evidence_lines else 'No tracking signatures matched'
    tech_info['technology_evidence_summary'] = ', '.join(summary_parts) if summary_parts else 'No tracking technologies detected'


def analyze_xhr_fetch_tracking_signals(html_str: str, page_url: str) -> Dict[str, Any]:
    """
    v24.5 XHR/Fetch/Ping Runtime Traffic Analyzer:
    Аналізує перехоплені Playwright XHR/Fetch/Beacon запити (`pw_xhr_req`, `pw_runtime_summary`),
    виявляє server-side tracking на нестандартних першосторонніх піддоменах (`x99.domain.com/collect`),
    Cloudflare Zaraz (`/cdn-cgi/zaraz/`) та first-party проксі-шляхах (`/sgtm/collect`, `/capi/`, `/mp/collect`).
    Інваріант: `xhr_fetch_traffic_analyzed` є True ЛИШЕ якщо `xhr_fetch_requests_inspected > 0`.
    """
    reg_dom = _extract_reg_domain_for_sgtm(page_url)
    summary: Dict[str, Any] = {}
    m_sum = PW_RUNTIME_SUMMARY_RE.search(html_str or '')
    if m_sum:
        try:
            parsed = json.loads(m_sum.group(1))
            if isinstance(parsed, dict):
                summary = parsed
        except Exception:
            summary = {}

    xhr_entries = PW_XHR_REQ_COMMENT_RE.findall(html_str or '')
    first_party_hits: List[str] = []
    seen: Set[str] = set()

    for res_type, u in xhr_entries:
        p = urlparse(u)
        nh = (p.hostname or '').lower().strip('.')
        path_q = f'{p.path}?{p.query}'
        path_q_low = path_q.lower()
        is_first_party = bool(reg_dom and (nh == reg_dom or nh.endswith(f'.{reg_dom}')))
        is_non_www_sub = bool(reg_dom and nh.endswith(f'.{reg_dom}') and nh != f'www.{reg_dom}')

        if is_first_party and NON_STANDARD_FIRST_PARTY_TRACKING_PATH_RE.search(path_q):
            ev = f'XHR/{res_type.upper()} 1st-party collect/Zaraz hit: {nh}{p.path[:60]}'
            if ev not in seen:
                seen.add(ev)
                first_party_hits.append(ev)
        elif is_non_www_sub and any(
            tok in path_q_low
            for tok in ('tid=g-', 'v=2&', 'en=page_view', 'en=purchase', 'dl=http', '_fbp', 'fbp=', 'ttclid', 'gclid', 'cid=')
        ):
            ev = f'XHR/{res_type.upper()} non-standard 1st-party tracking subdomain: {nh}{p.path[:60]}'
            if ev not in seen:
                seen.add(ev)
                first_party_hits.append(ev)

    for extra_u in (summary.get('first_party_collect_hits') or []):
        ev = f'XHR/Fetch 1st-party endpoint: {str(extra_u)[:120]}'
        if ev not in seen:
            seen.add(ev)
            first_party_hits.append(ev)

    total_inspected = max(len(xhr_entries), int(summary.get('total_xhr_fetch_count') or 0))
    analyzed = bool(total_inspected > 0)
    return {
        'xhr_fetch_traffic_analyzed': analyzed,
        'xhr_fetch_requests_inspected': total_inspected,
        'xhr_first_party_collect_endpoints': first_party_hits[:10],
        'xhr_urls': [u for _, u in xhr_entries],
        'ga4_runtime_events_summary': summary.get('ga4_events') or [],
    }


def detect_first_party_sgtm_endpoints(
    html_clean: str,
    gtm_str: str,
    net_urls: list[str],
    page_url: str,
) -> list[tuple[str, str]]:
    """
    Виявляє серверний трекінг (sGTM / Cloudflare Zaraz / CAPI / First-Party Collector) на першосторонніх
    піддоменах та `/cdn-cgi/zaraz/` у мережевих запитах Playwright, параметрах `transport_url` і HTML/GTM.
    Повертає список кортежів `(evidence_tier, evidence_str)` з ієрархією
    `RUNTIME_NETWORK_VERIFIED` / `CONFIGURED_IN_GTM` / `DETECTED_IN_HTML`.
    """
    reg_dom = _extract_reg_domain_for_sgtm(page_url)
    if not reg_dom or '.' not in reg_dom:
        return []

    hits: list[tuple[str, str]] = []
    seen_ev: Set[str] = set()

    for n_url in (net_urls or []):
        parsed = urlparse(n_url)
        nh = (parsed.hostname or '').lower().strip('.')
        if nh.endswith(f'.{reg_dom}') and nh != f'www.{reg_dom}':
            sub_label = nh[:-(len(reg_dom) + 1)].split('.')[0]
            path_q = f'{parsed.path}?{parsed.query}'.lower()
            if sub_label in SGTM_SUBDOMAIN_PREFIXES and (
                sub_label in SGTM_STRICT_RUNTIME_PREFIXES
                or any(tok in path_q for tok in ('/g/collect', '/gtm.js', '/gtag/js', 'tid=g-', 'v=2&', '/collect', '/metrics', '/events'))
            ):
                ev = f'1st-party sGTM subdomain request: {nh}{parsed.path[:60]}'
                if ev not in seen_ev:
                    seen_ev.add(ev)
                    hits.append(('RUNTIME_NETWORK_VERIFIED', ev))
        elif nh == reg_dom or nh == f'www.{reg_dom}':
            if NON_STANDARD_FIRST_PARTY_TRACKING_PATH_RE.search(f'{parsed.path}?{parsed.query}'):
                ev = f'1st-party sGTM/Zaraz path proxy request: {nh}{parsed.path[:60]}'
                if ev not in seen_ev:
                    seen_ev.add(ev)
                    hits.append(('RUNTIME_NETWORK_VERIFIED', ev))

    if CLOUDFLARE_ZARAZ_RE.search(html_clean or ''):
        ev = 'Cloudflare Zaraz server-side tag manager detected in HTML'
        if ev not in seen_ev:
            seen_ev.add(ev)
            hits.append(('DETECTED_IN_HTML', ev))

    for src_text, src_tier in ((gtm_str or '', 'CONFIGURED_IN_GTM'), (html_clean or '', 'DETECTED_IN_HTML')):
        if not src_text:
            continue
        for m_url in SGTM_TRANSPORT_URL_RE.findall(src_text):
            m_low = m_url.lower()
            if not any(g in m_low for g in ('google-analytics.com', 'googletagmanager.com', 'doubleclick.net')):
                ev = f'sGTM transport/server container URL: {m_url[:100]}'
                if ev not in seen_ev:
                    seen_ev.add(ev)
                    hits.append((src_tier, ev))

    sub_alt = '|'.join(re.escape(p) for p in SGTM_SUBDOMAIN_PREFIXES)
    fp_sub_re = re.compile(
        rf'https?://((?:{sub_alt})\.{re.escape(reg_dom)})(?:/[^\s"\'<>]*)?',
        re.IGNORECASE,
    )
    for src_text, src_tier in ((gtm_str or '', 'CONFIGURED_IN_GTM'), (html_clean or '', 'DETECTED_IN_HTML')):
        if not src_text:
            continue
        for m in fp_sub_re.finditer(src_text):
            full_u = m.group(0).lower()
            sub_host = m.group(1).lower()
            sub_prefix = sub_host.split('.', 1)[0]
            if (
                sub_prefix in SGTM_STRICT_RUNTIME_PREFIXES
                or any(tok in full_u for tok in ('/gtm.js', '/gtag', '/g/collect', '/collect', 'sgtm', 'sst.', 'stape.'))
            ):
                ev = f'1st-party sGTM endpoint in code: {sub_host}'
                if ev not in seen_ev:
                    seen_ev.add(ev)
                    hits.append((src_tier, ev))

    return hits


def cap_ga4_ids_and_confidence(
    raw_ids_str: str | None,
    max_display: int = 5,
    base_confidence: str | None = None,
) -> tuple[str | None, int | None, str | None]:
    if not raw_ids_str:
        return None, None, base_confidence
    seen: list[str] = []
    for item in str(raw_ids_str).split(';'):
        clean_id = item.strip().upper()
        if clean_id and clean_id not in seen:
            seen.append(clean_id)
    if not seen:
        return None, None, base_confidence
    total_count = len(seen)
    displayed = seen[:max(1, int(max_display))]
    conf = base_confidence or f'Verified ({total_count} GA4 property ID{"s" if total_count > 1 else ""})'
    return '; '.join(displayed), total_count, conf


def extract_embedded_headers_and_ssr_signals_v23_1(html: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        'csp_techs': {},
        'csp_gateways': set(),
        'cookie_techs': {},
        'has_enterprise_cdn': False,
        'ssr_cms': None,
    }
    if not html:
        return out

    m = HTTP_HEADERS_COMMENT_RE.search(html)
    if not m:
        return out

    try:
        hdrs = json.loads(m.group(1))
    except Exception:
        return out
    if not isinstance(hdrs, dict):
        return out

    csp_combined = ' '.join(
        str(hdrs.get(k) or '')
        for k in ('content-security-policy', 'content-security-policy-report-only')
    ).lower()

    if csp_combined:
        for domain_sig, tech_name in CSP_STRICT_SIGNATURES.items():
            if domain_sig in csp_combined:
                if tech_name in PAYMENT_GATEWAY_NAMES:
                    out['csp_gateways'].add(tech_name)
                else:
                    out['csp_techs'][tech_name] = f'CSP Header allowlist: {domain_sig}'

    cookie_names = [str(c).lower() for c in (hdrs.get('cookie_names') or [])]
    for c_name in cookie_names:
        if c_name in COOKIE_TECH_SIGNATURES:
            t_name = COOKIE_TECH_SIGNATURES[c_name]
            out['cookie_techs'][t_name] = f'HTTP Set-Cookie runtime cookie: {c_name}'
        elif c_name.startswith('_ga_'):
            out['cookie_techs']['Google Analytics (GA4)'] = f'HTTP Set-Cookie runtime cookie: {c_name}'
        elif c_name.startswith('amcv_'):
            out['cookie_techs']['Adobe Analytics'] = f'HTTP Set-Cookie runtime cookie: {c_name}'
        elif c_name.startswith('amp_'):
            out['cookie_techs']['Amplitude'] = f'HTTP Set-Cookie runtime cookie: {c_name}'
        elif c_name.startswith('mp_'):
            out['cookie_techs']['Mixpanel'] = f'HTTP Set-Cookie runtime cookie: {c_name}'

    if hdrs.get('x-shopid') or hdrs.get('x-shopify-stage'):
        out['ssr_cms'] = 'Shopify'
    elif hdrs.get('x-magento-tags'):
        out['ssr_cms'] = 'Magento'
    elif hdrs.get('sw-context-token'):
        out['ssr_cms'] = 'Shopware'

    if hdrs.get('x-akamai-transformed') or hdrs.get('cf-polished') or hdrs.get('cf-ew-via'):
        out['has_enterprise_cdn'] = True

    return out


def decode_apple_pay_merchant_association_safe(raw_text: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {'has_apple_pay': False, 'psp_gateways': []}
    if not raw_text or len(raw_text) < 40:
        return out
    low = raw_text.lower()
    if '<html' in low[:400] or '<!doctype' in low[:400]:
        return out

    psp_markers = {
        'merchant.com.stripe': 'Stripe',
        'merchant.com.adyen': 'Adyen',
        'merchant.com.braintree': 'Braintree',
        'merchant.com.checkout': 'Checkout.com',
        'merchant.com.mollie': 'Mollie',
        'merchant.com.worldpay': 'Worldpay',
        'merchant.com.klarna': 'Klarna',
    }
    found_psps: list[str] = []
    for sig, psp_name in psp_markers.items():
        if sig in low:
            found_psps.append(psp_name)
    if found_psps:
        out['has_apple_pay'] = True
        out['psp_gateways'] = sorted(set(found_psps))
    return out


def extract_shopify_pim_and_logistics_signals(html: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        'myshopify_canonical_domain': None,
        'demo_scheduler_tool': None,
        'has_automated_returns_portal': False,
        'logistics_carriers': [],
        'accessibility_widget': None,
        'enterprise_pim_and_cms': [],
        'enterprise_pim_evidence': {},
    }
    if not html:
        return out

    m_shop = SHOPIFY_SHOP_DOMAIN_RE.search(html)
    if m_shop:
        out['myshopify_canonical_domain'] = m_shop.group(1).lower()

    low = html.lower()
    for tool_name, patterns in SAFE_DEMO_SCHEDULER_PATTERNS.items():
        if any(p in low for p in patterns):
            out['demo_scheduler_tool'] = tool_name
            break

    carriers: Set[str] = set()
    for sig, (label, kind) in LOGISTICS_AND_RETURNS_SIGNATURES.items():
        if sig in low:
            if kind == 'returns_portal':
                out['has_automated_returns_portal'] = True
            else:
                carriers.add(label)
    out['logistics_carriers'] = sorted(carriers)

    for w_sig, w_name in EAA_ACCESSIBILITY_WIDGETS.items():
        if w_sig in low:
            out['accessibility_widget'] = w_name
            break

    pim_found: Set[str] = set()
    pim_ev: Dict[str, str] = {}
    for tech_name, sigs in ENTERPRISE_PIM_ERP_CMS_SIGNATURES.items():
        matched = next((s for s in sigs if s in low), None)
        if matched:
            pim_found.add(tech_name)
            pim_ev[tech_name] = f'HTML PIM/CMS signature: {matched}'
    out['enterprise_pim_and_cms'] = sorted(pim_found)
    out['enterprise_pim_evidence'] = pim_ev
    return out


def extract_account_scale_signals(
    html: str,
    ga4_ids_count: int | None = None,
    advertiser_sister_domains: list[str] | None = None,
    canonical_domain: str = '',
    tls_corporate_sans: list[str] | None = None,
) -> Dict[str, Any]:
    """
    v24.5 Суворий підрахунок ринків:
    `estimated_markets_count` НЕ роздувається лише з мовних версій `hreflang` на одному домені.
    Ринок зараховується за підтвердженими локалізованими доменами/піддоменами, регіональними
    шляхами з кодом країни (`en-us`, `de-at`), корпоративними TLS SAN, сестринськими доменами
    рекламодавця або регіональними GA4-властивостями (>=4).
    """
    reg_dom = _extract_reg_domain_for_sgtm(f'https://{canonical_domain}/') if canonical_domain else ''
    locales: Set[str] = set()
    localized_hosts: Set[str] = set()
    regional_country_paths: Set[str] = set()

    if html:
        sample = html[:120000]
        for m in HREFLANG_FULL_LINK_RE.finditer(sample):
            loc = (m.group(1) or m.group(4) or '').strip()
            href = (m.group(2) or m.group(3) or '').strip()
            if not loc or loc.lower() == 'x-default':
                continue
            locales.add(loc)
            try:
                p = urlparse(href)
            except Exception:
                continue
            h = (p.hostname or '').lower().removeprefix('www.')
            if h and reg_dom and h != reg_dom:
                localized_hosts.add(h)
            elif h and not reg_dom:
                localized_hosts.add(h)
            elif p.path:
                first_seg = p.path.strip('/').split('/')[0].lower()
                if re.match(r'^[a-z]{2}-[a-z]{2}$', first_seg):
                    regional_country_paths.add(first_seg)

        if not locales:
            for g1, g2 in HREFLANG_FALLBACK_RE.findall(sample):
                loc = (g1 or g2 or '').strip()
                if loc and loc.lower() != 'x-default':
                    locales.add(loc)

    verified_extra_domains: Set[str] = set(localized_hosts)
    for d in (tls_corporate_sans or []):
        if d and d != reg_dom:
            verified_extra_domains.add(d.lower())
    for d in (advertiser_sister_domains or []):
        if d and d != reg_dom:
            verified_extra_domains.add(d.lower())
    if reg_dom:
        verified_extra_domains.discard(reg_dom)

    ga4_cnt = int(ga4_ids_count or 0)
    ga4_market_est = max(1, ga4_cnt // 2) if ga4_cnt >= 4 else 1

    domain_backed_markets = (1 + len(verified_extra_domains)) if verified_extra_domains else 1
    regional_path_markets = len(regional_country_paths) if len(regional_country_paths) >= 2 else 1

    est_markets = max(1, domain_backed_markets, regional_path_markets, ga4_market_est)
    return {
        'estimated_markets_count': est_markets,
        'detected_market_locales': sorted(locales)[:20],
        'localized_domains_count': len(verified_extra_domains),
    }


def detect_agency_credits_from_html_and_gtm(
    html: str,
    gtm_js: str = '',
    brand_root: str = '',
) -> Optional[str]:
    b_low = (brand_root or '').lower().strip()
    if html:
        tail = html[-35000:] if len(html) > 35000 else html
        for m in AGENCY_CREDIT_RE.finditer(tail):
            cand = ' '.join(m.group(1).split()).strip(' .,:;-–—|/\\"\'')
            cand_low = cand.lower()
            if len(cand) < 3 or len(cand) > 40:
                continue
            if any(noise in cand_low for noise in AGENCY_CREDIT_NOISE):
                continue
            if b_low and len(b_low) >= 3 and b_low in cand_low:
                continue
            if any(ch.isdigit() for ch in cand) and len(cand) < 5:
                continue
            return cand

    # Не приписуємо стороннє агентство-підрядника самому агентству (фікс netpeak.ua -> Inweb Agency)
    if gtm_js and b_low not in KNOWN_AGENCY_SELF_BRANDS:
        for rx, sig_key, label in KNOWN_GTM_AGENCY_PATTERNS:
            if b_low and sig_key == b_low:
                continue
            if rx.search(gtm_js):
                return label

    return None


def detect_ats_from_html_or_dns(html: str, dns_ats_provider: str | None = None) -> tuple[str | None, str | None]:
    if html:
        for provider, rx in ATS_HTML_PATTERNS:
            m = rx.search(html)
            if m:
                slug = m.group(1).strip().lower()
                if slug and slug not in ('embed', 'api', 'v1', 'v3', 'jobs', 'careers', 'www'):
                    return provider, slug
    if dns_ats_provider:
        return dns_ats_provider, None
    return None, None


def _extract_ga4_ids_from_text(text: str, is_gtm: bool = False) -> Set[str]:
    found: Set[str] = set()
    if not text:
        return found
    for rx in (GTAG_CONFIG_GA4_REGEX, GA4_SCRIPT_SRC_REGEX, GA4_WIRE_REGEX):
        for m in rx.findall(text):
            found.add(m.upper())
    if is_gtm:
        for m in GTM_JSON_GA4_REGEX.findall(text):
            found.add(m.upper())
    for m in GA4_STRICT_10CHAR_REGEX.findall(text):
        up = m.upper()
        if not up.startswith(('G-TEST', 'G-XXXX', 'G-0000')):
            found.add(up)
    return found


def detect_tech_with_evidence(
    html: str,
    gtm_js: str,
    gtm_ids: list[str],
    page_url: str,
    scan_completeness: str = 'full',
) -> dict:
    """
    v24.5 Technical Evidence Engine:
    Жорстка ієрархія доказів:
      1. `allowlisted_in_csp` — лише дозвіл у HTTP CSP (не підтверджує активний тег);
      2. `DETECTED_IN_HTML` / `DETECTED_IN_DNS` — статична розмітка або DNS;
      3. `CONFIGURED_IN_GTM` — підтверджена конфігурація в розпакованому `gtm.js`;
      4. `RUNTIME_NETWORK_VERIFIED` — найвищий доказ (реальні мережеві запити Playwright
         або Set-Cookie).
    Якщо sGTM не виявлено позитивно, `server_side_tracking_assessment = 'SERVER_SIDE_TRACKING_STATUS_UNKNOWN'`.
    """
    html_str = html or ''
    gtm_str = gtm_js or ''
    html_clean_body = PW_RUNTIME_SUMMARY_RE.sub(
        '',
        PW_XHR_REQ_COMMENT_RE.sub(
            '',
            PW_NET_REQ_COMMENT_RE.sub('', HTTP_HEADERS_COMMENT_RE.sub('', html_str)),
        ),
    )
    html_low = html_clean_body.lower()
    gtm_low = gtm_str.lower()

    evidence_map: Dict[str, Dict[str, str]] = {}

    def _record_tech(tech_name: str, tier: str, source: str, evidence_detail: str) -> None:
        existing = evidence_map.get(tech_name)
        if not existing or EVIDENCE_TIER_RANK.get(tier, 0) > EVIDENCE_TIER_RANK.get(existing.get('verification_tier', ''), 0):
            evidence_map[tech_name] = {
                'verification_tier': tier,
                'source': source,
                'evidence': evidence_detail[:220],
            }

    hdr_info = extract_embedded_headers_and_ssr_signals_v23_1(html_str)
    for tech_name, csp_ev in hdr_info['csp_techs'].items():
        _record_tech(tech_name, 'allowlisted_in_csp', 'http_headers_csp', csp_ev)
    for tech_name, ck_ev in hdr_info['cookie_techs'].items():
        _record_tech(tech_name, 'RUNTIME_NETWORK_VERIFIED', 'runtime_cookie', ck_ev)

    xhr_info = analyze_xhr_fetch_tracking_signals(html_str, page_url)
    for xhr_ev in xhr_info['xhr_first_party_collect_endpoints']:
        _record_tech('Server-Side GTM (sGTM)', 'RUNTIME_NETWORK_VERIFIED', 'runtime_xhr_fetch', xhr_ev)

    net_urls = list(dict.fromkeys(PW_NET_REQ_COMMENT_RE.findall(html_str) + xhr_info['xhr_urls']))
    runtime_ga4_hit_counts: Counter = Counter()
    runtime_ga4_event_counts: Counter = Counter()
    consent_mode_signals: Set[str] = set()
    sgtm_hosts: Set[str] = set()

    for n_url in net_urls:
        n_low = n_url.lower()
        for tech_name, markers in RUNTIME_NET_SIGNATURES.items():
            if any(mk in n_low for mk in markers):
                _record_tech(tech_name, 'RUNTIME_NETWORK_VERIFIED', 'runtime_network', f'Playwright network hit: {n_url[:140]}')

        if '/g/collect' in n_low or '/collect?' in n_low:
            try:
                qs = parse_qs(urlparse(n_url).query)
                tids = [t.upper() for t in qs.get('tid', []) if t.upper().startswith('G-')]
                ev_names = [e.lower() for e in qs.get('en', [])] or ['hit']
                for tid in tids:
                    runtime_ga4_hit_counts[tid] += 1
                    for en_val in ev_names:
                        runtime_ga4_event_counts[(tid, en_val)] += 1
            except Exception:
                pass
            m_sgtm = SGTM_FIRST_PARTY_COLLECT_REGEX.search(n_url)
            if m_sgtm:
                sgtm_hosts.add(m_sgtm.group(1).lower())
                _record_tech('Server-Side GTM (sGTM)', 'RUNTIME_NETWORK_VERIFIED', 'runtime_network', f'1st-party sGTM collect endpoint: {m_sgtm.group(1)}')

        for gcs_m in CONSENT_MODE_V2_GCS_REGEX.findall(n_url):
            consent_mode_signals.add(f'gcs={gcs_m}')
        for gcd_m in CONSENT_MODE_V2_GCD_REGEX.findall(n_url):
            consent_mode_signals.add(f'gcd={gcd_m}')

    for fp_tier, fp_ev in detect_first_party_sgtm_endpoints(html_clean_body, gtm_str, net_urls, page_url):
        src_lbl = (
            'runtime_network' if fp_tier == 'RUNTIME_NETWORK_VERIFIED'
            else ('gtm_container' if fp_tier == 'CONFIGURED_IN_GTM' else 'html')
        )
        _record_tech('Server-Side GTM (sGTM)', fp_tier, src_lbl, fp_ev)

    valid_gtms = sorted({g.upper() for g in (gtm_ids or []) if is_valid_gtm_id(g)})
    if valid_gtms:
        gtm_tier = 'CONFIGURED_IN_GTM' if gtm_str else 'DETECTED_IN_HTML'
        _record_tech('Google Tag Manager', gtm_tier, 'gtm_container' if gtm_str else 'html', f'Container IDs: {", ".join(valid_gtms[:4])}')

    html_ga4_ids = _extract_ga4_ids_from_text(html_clean_body, is_gtm=False)
    gtm_ga4_ids = _extract_ga4_ids_from_text(gtm_str, is_gtm=True)
    net_ga4_ids = set(runtime_ga4_hit_counts.keys())

    if net_ga4_ids:
        _record_tech('Google Analytics (GA4)', 'RUNTIME_NETWORK_VERIFIED', 'runtime_network', f'Active /g/collect hits for {", ".join(sorted(net_ga4_ids)[:3])}')
    elif gtm_ga4_ids:
        _record_tech('Google Analytics (GA4)', 'CONFIGURED_IN_GTM', 'gtm_container', f'Measurement IDs in GTM: {", ".join(sorted(gtm_ga4_ids)[:3])}')
    elif html_ga4_ids:
        _record_tech('Google Analytics (GA4)', 'DETECTED_IN_HTML', 'html', f'Measurement IDs in HTML: {", ".join(sorted(html_ga4_ids)[:3])}')

    gads_html = set(GOOGLE_ADS_REGEX.findall(html_clean_body))
    gads_gtm = set(GOOGLE_ADS_REGEX.findall(gtm_str))
    if gads_gtm:
        _record_tech('Google Ads Conversion', 'CONFIGURED_IN_GTM', 'gtm_container', f'Conversion IDs in GTM: {", ".join(sorted(gads_gtm)[:3])}')
    elif gads_html:
        _record_tech('Google Ads Conversion', 'DETECTED_IN_HTML', 'html', f'Conversion IDs in HTML: {", ".join(sorted(gads_html)[:3])}')

    for m_loader in SGTM_CUSTOM_LOADER_REGEX.findall(html_clean_body):
        _record_tech('Server-Side GTM (sGTM)', 'DETECTED_IN_HTML', 'html', f'Custom sGTM loader: {m_loader[:100]}')
    for m_coll in SGTM_FIRST_PARTY_COLLECT_REGEX.findall(gtm_str):
        sgtm_hosts.add(m_coll.lower())
        _record_tech('Server-Side GTM (sGTM)', 'CONFIGURED_IN_GTM', 'gtm_container', f'First-party sGTM endpoint in GTM: {m_coll}')
    for m_coll in SGTM_FIRST_PARTY_COLLECT_REGEX.findall(html_clean_body):
        sgtm_hosts.add(m_coll.lower())
        _record_tech('Server-Side GTM (sGTM)', 'DETECTED_IN_HTML', 'html', f'First-party sGTM endpoint in HTML: {m_coll}')

    for gcs_m in CONSENT_MODE_V2_GCS_REGEX.findall(html_clean_body + '\n' + gtm_str):
        consent_mode_signals.add(f'gcs={gcs_m}')
    for gcd_m in CONSENT_MODE_V2_GCD_REGEX.findall(html_clean_body + '\n' + gtm_str):
        consent_mode_signals.add(f'gcd={gcd_m}')

    for tech_name, sigs in AD_AND_ANALYTICS_SIGNATURES.items():
        if gtm_low:
            matched_gtm = next((s for s in sigs if s in gtm_low), None)
            if matched_gtm:
                _record_tech(tech_name, 'CONFIGURED_IN_GTM', 'gtm_container', f'GTM container signature: {matched_gtm}')
        matched_html = next((s for s in sigs if s in html_low), None)
        if matched_html:
            _record_tech(tech_name, 'DETECTED_IN_HTML', 'html', f'HTML signature: {matched_html}')

    detected_cms_list: list[str] = []
    if hdr_info.get('ssr_cms'):
        detected_cms_list.append(hdr_info['ssr_cms'])
        _record_tech(hdr_info['ssr_cms'], 'DETECTED_IN_HTML', 'http_headers_ssr', f'SSR header: {hdr_info["ssr_cms"]}')

    for cms_name, sigs in CMS_HTML_ONLY_SIGNATURES.items():
        matched_cms = next((s for s in sigs if s in html_low), None)
        if matched_cms:
            if cms_name not in detected_cms_list:
                detected_cms_list.append(cms_name)
            _record_tech(cms_name, 'DETECTED_IN_HTML', 'html', f'CMS signature: {matched_cms}')

    if 'Shopify' in detected_cms_list and 'WordPress' in detected_cms_list:
        detected_cms_list = [c for c in detected_cms_list if c != 'WordPress']
        evidence_map.pop('WordPress', None)
    if 'WooCommerce' in detected_cms_list and 'WordPress' not in detected_cms_list:
        detected_cms_list.append('WordPress')

    payment_gateways: Set[str] = set(hdr_info['csp_gateways'])
    for psp_name, sigs in PAYMENT_HTML_SIGNATURES.items():
        if any(s in html_low or s in gtm_low for s in sigs):
            payment_gateways.add(psp_name)

    has_cookie_banner = any(m in html_low for m in COOKIE_CONSENT_MARKERS)

    dup_ga4_events = [
        f'{tid} ({ev} x{cnt})'
        for (tid, ev), cnt in sorted(runtime_ga4_event_counts.items())
        if cnt >= 2 and ev in ('page_view', 'purchase', 'begin_checkout', 'add_to_cart', 'hit')
    ]
    dup_ga4_ids = sorted(html_ga4_ids & gtm_ga4_ids)
    dup_runtime_confirmed = bool(
        dup_ga4_events or any(runtime_ga4_hit_counts.get(gid, 0) >= 2 for gid in dup_ga4_ids)
    )
    if not dup_ga4_ids:
        runtime_multi = sorted(gid for gid, cnt in runtime_ga4_hit_counts.items() if cnt >= 2)
        if runtime_multi:
            dup_ga4_ids = runtime_multi
            dup_runtime_confirmed = True

    all_detected_techs = sorted(evidence_map.keys())
    effective_completeness = scan_completeness
    if all_detected_techs and all(
        info.get('verification_tier') == 'allowlisted_in_csp' for info in evidence_map.values()
    ):
        effective_completeness = 'partial_csp_headers'

    all_ga4_combined = sorted(html_ga4_ids | gtm_ga4_ids | net_ga4_ids)
    raw_ga4_joined = '; '.join(all_ga4_combined) if all_ga4_combined else None

    ga4_tier = (evidence_map.get('Google Analytics (GA4)') or {}).get('verification_tier')
    if ga4_tier == 'RUNTIME_NETWORK_VERIFIED':
        base_ga4_conf = f'RUNTIME_NETWORK_VERIFIED ({len(all_ga4_combined)} GA4 ID{"s" if len(all_ga4_combined) != 1 else ""})'
    elif ga4_tier == 'CONFIGURED_IN_GTM':
        base_ga4_conf = f'CONFIGURED_IN_GTM ({len(all_ga4_combined)} GA4 ID{"s" if len(all_ga4_combined) != 1 else ""})'
    elif ga4_tier == 'DETECTED_IN_HTML':
        base_ga4_conf = f'DETECTED_IN_HTML ({len(all_ga4_combined)} GA4 ID{"s" if len(all_ga4_combined) != 1 else ""})'
    elif ga4_tier == 'allowlisted_in_csp':
        base_ga4_conf = 'Low (CSP Header Allowlist Only — Tag Firing Unverified)'
    else:
        base_ga4_conf = None

    all_ga4_str, all_ga4_count, ga4_conf = cap_ga4_ids_and_confidence(
        raw_ga4_joined,
        max_display=MAX_DISPLAY_GA4_IDS,
        base_confidence=base_ga4_conf,
    )

    tech_verification_tiers = {
        t: info['verification_tier'] for t, info in evidence_map.items()
    }

    if ga4_tier == 'RUNTIME_NETWORK_VERIFIED':
        tag_runtime_status = 'RUNTIME_NETWORK_VERIFIED'
    elif (html_ga4_ids or gtm_ga4_ids) and xhr_info['xhr_fetch_traffic_analyzed'] and not net_ga4_ids:
        tag_runtime_status = 'CONSENT_GATED_OR_SILENT'
    elif gtm_ga4_ids or valid_gtms:
        tag_runtime_status = 'CONFIGURED_IN_GTM'
    elif html_ga4_ids or all_detected_techs:
        tag_runtime_status = 'DETECTED_IN_HTML'
    else:
        tag_runtime_status = 'NO_TAGS_OBSERVED'

    confirmed_martech_platforms = sorted(
        t for t, tier in tech_verification_tiers.items()
        if tier in CONFIRMED_EVIDENCE_TIERS
        and t not in NON_MARTECH_INFRA_LABELS
    )

    sgtm_tier = tech_verification_tiers.get('Server-Side GTM (sGTM)')
    if sgtm_tier == 'RUNTIME_NETWORK_VERIFIED':
        sgtm_assessment = 'RUNTIME_NETWORK_VERIFIED_SGTM'
    elif sgtm_tier == 'CONFIGURED_IN_GTM':
        sgtm_assessment = 'CONFIGURED_IN_GTM_SGTM'
    elif sgtm_tier == 'DETECTED_IN_HTML':
        sgtm_assessment = 'DETECTED_IN_HTML_SGTM'
    else:
        sgtm_assessment = 'SERVER_SIDE_TRACKING_STATUS_UNKNOWN'

    evidence_lines = [
        f"{t} [{info['verification_tier']}]: {info['evidence']}"
        for t, info in sorted(evidence_map.items())
    ]
    summary_parts = [
        f"{t} ({info['verification_tier']})"
        for t, info in sorted(evidence_map.items())[:8]
    ]

    return {
        'has_meta_pixel': 'Meta Pixel' in evidence_map,
        'has_tiktok_pixel': 'TikTok Pixel' in evidence_map,
        'has_google_ads': 'Google Ads Conversion' in evidence_map,
        'has_linkedin_pixel': 'LinkedIn Insight Tag' in evidence_map,
        'has_pinterest_tag': 'Pinterest Tag' in evidence_map,
        'has_hubspot': 'HubSpot' in evidence_map,
        'has_klaviyo': 'Klaviyo' in evidence_map,
        'has_ga4': 'Google Analytics (GA4)' in evidence_map,
        'has_gtm': 'Google Tag Manager' in evidence_map,
        'has_sgtm': 'Server-Side GTM (sGTM)' in evidence_map,
        'has_esp_retention': bool({'Klaviyo', 'HubSpot', 'Braze'} & set(evidence_map.keys())),
        'has_enterprise_cdn': bool(hdr_info.get('has_enterprise_cdn')),
        'gtm_ids': valid_gtms,
        'all_ga4_ids': all_ga4_str,
        'all_ga4_ids_count': all_ga4_count,
        'ga4_detection_confidence': ga4_conf,
        'duplicate_ga4_ids': dup_ga4_ids,
        'duplicate_ga4_events': dup_ga4_events,
        'duplicate_ga4_runtime_confirmed': dup_runtime_confirmed,
        'tag_runtime_status': tag_runtime_status,
        'has_cookie_banner': has_cookie_banner,
        'has_consent_mode_v2_signals': bool(consent_mode_signals),
        'consent_mode_v2_signals': sorted(consent_mode_signals),
        'xhr_fetch_traffic_analyzed': xhr_info['xhr_fetch_traffic_analyzed'],
        'xhr_fetch_requests_inspected': xhr_info['xhr_fetch_requests_inspected'],
        'xhr_first_party_collect_endpoints': xhr_info['xhr_first_party_collect_endpoints'],
        'server_side_tracking_assessment': sgtm_assessment,
        'detected_cms_list': detected_cms_list,
        'detected_cms': '; '.join(detected_cms_list) if detected_cms_list else None,
        'payment_gateways': sorted(payment_gateways),
        'detected_technologies_list': all_detected_techs,
        'confirmed_martech_platforms': confirmed_martech_platforms,
        'tech_verification_tiers': tech_verification_tiers,
        'technology_evidence_summary': ', '.join(summary_parts) if summary_parts else 'No tracking technologies detected',
        'technology_evidence': ' | '.join(evidence_lines) if evidence_lines else 'No tracking signatures matched',
        'technology_evidence_json': json.dumps(evidence_map, ensure_ascii=False) if evidence_map else None,
        'tech_scan_completeness': effective_completeness,
    }


def detect_broken_attribution_red_flags(
    tech_info: dict,
    company_category: str = '',
    is_eu_gdpr: bool = False,
    pw_used: bool = False,
) -> list[str]:
    if company_category == 'Non-Profit / Education / Institution':
        return []

    red_flags: list[str] = []
    dup_ids = tech_info.get('duplicate_ga4_ids') or []
    dup_events = tech_info.get('duplicate_ga4_events') or []
    dup_rt = bool(tech_info.get('duplicate_ga4_runtime_confirmed'))
    if dup_ids:
        if dup_rt:
            ev_detail = f" — {', '.join(dup_events[:2])}" if dup_events else ''
            red_flags.append(
                f"Duplicate GA4 Firing [RUNTIME_NETWORK_VERIFIED] ({dup_ids[0]}{ev_detail})"
            )
        else:
            red_flags.append(
                f"Duplicate GA4 Config [CONFIGURED_IN_GTM + DETECTED_IN_HTML] ({dup_ids[0]} — runtime verification needed)"
            )

    if tech_info.get('tag_runtime_status') == 'CONSENT_GATED_OR_SILENT':
        red_flags.append(
            'GA4 Tag Silent After Render [CONSENT_GATED_OR_SILENT] (configured in code/GTM, zero /g/collect network hits observed)'
        )

    scan_comp = str(tech_info.get('tech_scan_completeness') or 'full')
    tiers = tech_info.get('tech_verification_tiers') or {}
    gads_tier = tiers.get('Google Ads Conversion', '')

    if (
        is_eu_gdpr
        and tech_info.get('has_google_ads')
        and gads_tier != 'allowlisted_in_csp'
        and not tech_info.get('has_consent_mode_v2_signals')
        and scan_comp == 'full'
        and (pw_used or tech_info.get('has_cookie_banner'))
    ):
        red_flags.append(
            'EU Consent Mode v2 Gap (Google Ads active in EEA/UK without observable gcs/gcd consent signals)'
        )

    return red_flags


def build_summary_from_cached_record(rec: dict) -> str:
    tech_str = str(rec.get('detected_technologies') or '')
    techs = [x.strip() for x in tech_str.split(';') if x.strip()]
    if not techs:
        return 'No tracking technologies in cached snapshot'
    ga4_str = rec.get('all_ga4_ids')
    ga4_note = f' [GA4: {ga4_str}]' if ga4_str else ''
    return f"{', '.join(techs[:6])}{ga4_note} (Cached Snapshot)"


def build_evidence_json_from_cached_record(rec: dict, source_label: str = 'cache') -> str | None:
    tech_str = str(rec.get('detected_technologies') or '')
    techs = [x.strip() for x in tech_str.split(';') if x.strip()]
    if not techs:
        return None
    ev_map = {
        t: {
            'verification_tier': 'DETECTED_IN_HTML',
            'source': source_label,
            'evidence': f'Recovered from {source_label}',
        }
        for t in techs
    }
    return json.dumps(ev_map, ensure_ascii=False)


async def fetch_google_ads_transparency_intel_v23_1(
    http_client: Any,
    domain: str,
    etld_func: Callable[[str], tuple[str, str]],
    infra_denylist: tuple[str, ...] = (),
    proxy_url: Optional[str] = None,
) -> Dict[str, Any]:
    global _ADS_RPC_LAST_CALL_MONO
    out: Dict[str, Any] = {
        'ads_rpc_status': 'not_checked',
        'ads_active_last_30d': None,
        'active_ad_formats': [],
        'verified_advertiser_legal_name': None,
        'advertiser_sister_domains': [],
    }
    reg_dom, brand_root = etld_func(domain)
    target = reg_dom or domain.lower().strip()
    if not target:
        return out

    rpc_url = 'https://adstransparency.google.com/anji/_/rpc/SearchService/SearchSuggestions?authuser='
    payload = {'1': target, '2': 5, '3': 5}
    headers = {
        'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
        'Origin': 'https://adstransparency.google.com',
        'Referer': 'https://adstransparency.google.com/',
    }
    req_kwargs: Dict[str, Any] = {
        'data': {'f.req': json.dumps(payload)},
        'headers': headers,
        'timeout': 3.2,
    }
    if proxy_url:
        req_kwargs['proxies'] = {'http': proxy_url, 'https': proxy_url}

    async with _ADS_RPC_SEMAPHORE:
        for attempt in range(2):
            now_m = time.monotonic()
            wait_s = _ADS_RPC_MIN_INTERVAL_SEC - (now_m - _ADS_RPC_LAST_CALL_MONO)
            if wait_s > 0:
                await asyncio.sleep(wait_s)
            _ADS_RPC_LAST_CALL_MONO = time.monotonic()

            try:
                resp = await http_client.post(rpc_url, **req_kwargs)
                if resp.status_code == 429 and attempt == 0:
                    await asyncio.sleep(1.0)
                    continue
                if resp.status_code == 200 and resp.text:
                    body = resp.text.lstrip(")]}'\n ")
                    data = json.loads(body)
                    suggestions = data.get('1') or []
                    raw_low = body.lower()
                    b_check = (brand_root or '').lower().strip()
                    has_domain_or_brand_match = (
                        target in raw_low or (len(b_check) >= 3 and b_check in raw_low)
                    )
                    if isinstance(suggestions, list) and suggestions and has_domain_or_brand_match:
                        out['ads_rpc_status'] = 'verified_active_advertiser'
                        out['ads_active_last_30d'] = True
                        formats_found: list[str] = []
                        if 'search' in raw_low or 'text' in raw_low:
                            formats_found.append('Search')
                        if 'shopping' in raw_low or 'merchant' in raw_low:
                            formats_found.append('Shopping')
                        if 'video' in raw_low or 'youtube' in raw_low:
                            formats_found.append('Video')
                        if 'display' in raw_low or 'image' in raw_low:
                            formats_found.append('Display')
                        out['active_ad_formats'] = list(dict.fromkeys(formats_found))

                        first_item = suggestions[0]
                        if isinstance(first_item, dict):
                            adv_obj = first_item.get('1') or {}
                            if isinstance(adv_obj, dict):
                                legal_n = adv_obj.get('1')
                                if legal_n and isinstance(legal_n, str):
                                    out['verified_advertiser_legal_name'] = legal_n.strip()
                    else:
                        out['ads_rpc_status'] = 'checked_no_active_ads'
                        out['ads_active_last_30d'] = False
                else:
                    out['ads_rpc_status'] = f'rpc_http_{resp.status_code}'
                    out['ads_active_last_30d'] = None
                break
            except Exception:
                out['ads_rpc_status'] = 'rpc_timeout_or_blocked'
                out['ads_active_last_30d'] = None
                break
    return out


def _collect_dept_names(raw_val: Any, target_set: Set[str]) -> None:
    """
    Нормалізує значення відділів із різних ATS (Workable повертає `list[str]`,
    Greenhouse — `list[dict]`, SmartRecruiters — `dict`, Lever — `str`),
    виключаючи подвійну серіалізацію на кшталт `"['Retail']"`.
    """
    if not raw_val:
        return
    if isinstance(raw_val, str):
        clean = raw_val.strip()
        if clean.startswith('[') and clean.endswith(']'):
            try:
                parsed = json.loads(clean.replace("'", '"'))
                if isinstance(parsed, list):
                    _collect_dept_names(parsed, target_set)
                    return
            except Exception:
                pass
        if clean:
            target_set.add(clean)
    elif isinstance(raw_val, (list, tuple, set)):
        for item in raw_val:
            _collect_dept_names(item, target_set)
    elif isinstance(raw_val, dict):
        for k in ('name', 'label', 'title', 'department'):
            val = raw_val.get(k)
            if val:
                _collect_dept_names(val, target_set)
                break


async def fetch_public_ats_hiring_intel(
    http_client: Any,
    ats_provider: str | None,
    brand_slug: str,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        'ats_provider': ats_provider,
        'open_positions_total': None,
        'hiring_departments': [],
        'hiring_marketing_or_data_roles': None,
    }
    if not brand_slug or not ats_provider:
        return out

    titles: List[str] = []
    depts: Set[str] = set()

    try:
        if ats_provider == 'Greenhouse':
            resp = await http_client.get(
                f'https://boards-api.greenhouse.io/v1/boards/{brand_slug}/jobs',
                timeout=2.4,
            )
            if resp.status_code == 200:
                jobs = resp.json().get('jobs') or []
                out['open_positions_total'] = len(jobs)
                for j in jobs[:80]:
                    if j.get('title'):
                        titles.append(str(j['title']))
                    _collect_dept_names(j.get('departments'), depts)

        elif ats_provider == 'Lever':
            resp = await http_client.get(
                f'https://api.lever.co/v0/postings/{brand_slug}?mode=json',
                timeout=2.4,
            )
            if resp.status_code == 200:
                jobs = resp.json() if isinstance(resp.json(), list) else []
                out['open_positions_total'] = len(jobs)
                for j in jobs[:80]:
                    if j.get('text'):
                        titles.append(str(j['text']))
                    cats = j.get('categories') or {}
                    if isinstance(cats, dict):
                        _collect_dept_names(cats.get('department'), depts)

        elif ats_provider == 'Workable':
            resp = await http_client.post(
                f'https://apply.workable.com/api/v3/accounts/{brand_slug}/jobs',
                json={'query': '', 'location': [], 'department': [], 'worktype': []},
                timeout=2.4,
            )
            if resp.status_code == 200:
                data = resp.json()
                jobs = data.get('results') or []
                out['open_positions_total'] = int(data.get('total') or len(jobs))
                for j in jobs[:80]:
                    if j.get('title'):
                        titles.append(str(j['title']))
                    _collect_dept_names(j.get('department'), depts)

        elif ats_provider == 'SmartRecruiters':
            resp = await http_client.get(
                f'https://api.smartrecruiters.com/v1/companies/{brand_slug}/postings',
                timeout=2.4,
            )
            if resp.status_code == 200:
                data = resp.json()
                jobs = data.get('content') or []
                out['open_positions_total'] = int(data.get('totalFound') or len(jobs))
                for j in jobs[:80]:
                    if j.get('name'):
                        titles.append(str(j['name']))
                    _collect_dept_names(j.get('department'), depts)

        elif ats_provider == 'Ashby':
            resp = await http_client.get(
                f'https://api.ashbyhq.com/posting-api/job-board/{brand_slug}',
                timeout=2.4,
            )
            if resp.status_code == 200:
                data = resp.json()
                jobs = data.get('jobs') or []
                out['open_positions_total'] = len(jobs)
                for j in jobs[:80]:
                    if j.get('title'):
                        titles.append(str(j['title']))
                    _collect_dept_names(j.get('department') or j.get('team'), depts)

        elif ats_provider == 'Personio':
            resp = await http_client.get(
                f'https://{brand_slug}.jobs.personio.de/xml',
                timeout=2.4,
            )
            if resp.status_code == 200 and '<position>' in resp.text:
                xml_txt = resp.text
                pos_titles = re.findall(r'<name>\s*<!\[CDATA\[(.*?)\]\]>\s*</name>|<name>(.*?)</name>', xml_txt)
                pos_depts = re.findall(r'<department>\s*<!\[CDATA\[(.*?)\]\]>\s*</department>|<department>(.*?)</department>', xml_txt)
                cleaned_t = [a or b for a, b in pos_titles if (a or b)]
                out['open_positions_total'] = len(cleaned_t)
                titles.extend(cleaned_t[:80])
                for a, b in pos_depts:
                    _collect_dept_names(a or b, depts)
    except Exception:
        pass

    if out['open_positions_total'] is not None:
        out['hiring_departments'] = sorted(depts)[:8]
        combined_text = ' '.join(titles + list(depts))
        out['hiring_marketing_or_data_roles'] = bool(MARKETING_DATA_JOB_RE.search(combined_text))

    return out
