from datetime import datetime, timezone
import re
from urllib.parse import urlparse

MAX_HTML_BYTES = 1_500_000
CACHE_SCHEMA_VERSION = 32
MIN_COMPATIBLE_CACHE_SCHEMA = 31
EVERGREEN_MAX_AGE_DAYS = 180
MAX_DISPLAY_GA4_IDS = 50

EMAIL_REGEX = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
HEX_HASH_LOCAL_REGEX = re.compile(r'^[a-f0-9]{20,}$', re.IGNORECASE)

SCHEMA_PHONE_REGEX = re.compile(
    r'"(?:telephone|phone|contactPhone|phoneNumber|tel)"\s*:\s*"([^"]{7,30})"',
    re.IGNORECASE
)

GTM_ID_REGEX = re.compile(r'\bGTM-[A-Z0-9]{5,10}\b', re.IGNORECASE)

SGTM_CUSTOM_LOADER_REGEX = re.compile(
    r'https?://(?!(?:[a-z0-9.-]+\.)?'
    r'(?:googletagmanager\.com|google-analytics\.com|analytics\.google\.com|'
    r'doubleclick\.net|googleadservices\.com|googlesyndication\.com|'
    r'google\.com|googleapis\.com|gstatic\.com)\b)'
    r'[a-zA-Z0-9.-]+/gtm\.js\?id=GTM-[A-Z0-9]+',
    re.IGNORECASE
)

SGTM_FIRST_PARTY_COLLECT_REGEX = re.compile(
    r'https?://(?!(?:[a-z0-9.-]+\.)?'
    r'(?:googletagmanager\.com|google-analytics\.com|analytics\.google\.com|'
    r'doubleclick\.net|googleadservices\.com|googlesyndication\.com|'
    r'google\.com|googleapis\.com|gstatic\.com)\b)'
    r'([a-zA-Z0-9.-]+)/g/collect\?[^"\'\s<>]*?(?:^|[?&])tid=G-[A-Z0-9]{6,12}\b',
    re.IGNORECASE
)

CONSENT_MODE_V2_GCS_REGEX = re.compile(r'(?:[?&])gcs=(G1[01][01])\b')
CONSENT_MODE_V2_GCD_REGEX = re.compile(r'(?:[?&])gcd=([0-9a-zA-Z_-]{8,40})\b')

CMP_ACCEPT_SELECTORS = (
    '#onetrust-accept-btn-handler',
    '#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll',
    '#CybotCookiebotDialogBodyButtonAccept',
    '[data-testid="uc-accept-all-button"]',
    '#didomi-notice-agree-button',
    '.cmplz-accept',
    '[data-cookiefirst-action="accept"]',
    'button#cookie-accept',
    'button[id*="accept-all" i]',
    'button[id*="accept" i]',
    'button[class*="accept-all" i]',
)

GA4_STRICT_10CHAR_REGEX = re.compile(r'\bG-(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{8,10}\b')

GTAG_CONFIG_GA4_REGEX = re.compile(
    r"gtag\(\s*['\"]config['\"]\s*,\s*['\"](G-(?=[A-Z0-9]*\d)[A-Z0-9]{6,12})['\"]",
    re.IGNORECASE
)
GA4_SCRIPT_SRC_REGEX = re.compile(
    r"googletagmanager\.com/gtag/js\?[^'\"\s>]*?\bid=(G-(?=[A-Z0-9]*\d)[A-Z0-9]{6,12})\b",
    re.IGNORECASE
)
GA4_WIRE_REGEX = re.compile(
    r"google-analytics\.com/g/collect\?[^'\"\s>]*?(?:^|[?&])tid=(G-(?=[A-Z0-9]*\d)[A-Z0-9]{6,12})\b",
    re.IGNORECASE
)
GTM_JSON_GA4_REGEX = re.compile(
    r"['\"](?:vtp_)?(?:measurement_?[Ii]d(?:Override)?|tag_?[Ii]d|send_?[Tt]o|"
    r"ga_measurement_?[Ii]d)['\"]\s*[:,\s]\s*['\"](G-(?=[A-Z0-9]*\d)[A-Z0-9]{8,12})['\"]",
    re.IGNORECASE
)

GOOGLE_ADS_REGEX = re.compile(r'\bAW-\d{6,12}\b')

CHECKOUT_REDIRECT_HOSTS = re.compile(
    r'^(?:[a-z]{2}\.)?(?:checkout|cart|pay|secure|billing)\.',
    re.IGNORECASE
)

SOFT_404_TITLE_REGEX = re.compile(
    r'^\s*(?:404|error\s*404|page\s*not\s*found|not\s*found|'
    r'сторінк[уа]\s+не\s+знайдено|сторінка\s+не\s+знайдена|помилка\s*404|'
    r'seite\s+nicht\s+gefunden|page\s+introuvable|página\s+no\s+encontrada|'
    r'pagina\s+non\s+trovata|nie\s+znaleziono\s+strony)'
    r'(?:\s*[\|\-–—:!.]|\s*$)',
    re.IGNORECASE
)

DM_SOURCE_BLACKLIST = re.compile(
    r'/(?:privacy|policy|datenschutz|gdpr|cookie|dmca|testimonial|testimonials|'
    r'reviews|case-studies|case-study|clients|stories|politique-de-confidentialite|'
    r'privacidad|polityka-prywatnosci|privacybeleid|brands|brand|catalog|katalog)\b',
    re.IGNORECASE
)
DM_LEGAL_SOURCE_FLAG = re.compile(
    r'/(?:oferta|offer|publichna|publichnaja|terms|dogovir|ugoda|conditions|'
    r'impressum|mentions-legales|aviso-legal|agb|cgv|regulamin|voorwaarden)\b',
    re.IGNORECASE
)

GTM_FALSE_POSITIVES = {
    'GTM-PAGE', 'GTM-SUITE', 'GTM-SECTION', 'GTM-WRAPPER', 'GTM-HEADER',
    'GTM-FOOTER', 'GTM-BUTTON', 'GTM-CLICK', 'GTM-EVENT', 'GTM-LOADER',
    'GTM-SCRIPT', 'GTM-DATA', 'GTM-CONTAINER', 'GTM-BLOCK', 'GTM-FORM',
    'GTM-MODAL', 'GTM-BANNER', 'GTM-SLIDER', 'GTM-MENU', 'GTM-NAV',
    'GTM-TRACK', 'GTM-NOSCRIPT', 'GTM-IFRAME', 'GTM-CUSTOM', 'GTM-CONFIG',
    'GTM-LABEL', 'GTM-VALUE', 'GTM-TRIGGER', 'GTM-VARIABLE', 'GTM-TAG', 'GTM-MACRO'
}

# v24.5: Пріоритетні розширені операційні ролі маркетингу, digital, growth та e-commerce
ROLES_REGEX_PART = (
    r'(?:CMO|Chief Marketing Officer|VP of Marketing|VP Marketing|SVP Marketing|SVP of Marketing|'
    r'Head of Marketing|Marketing Director|Director of Marketing|Head of Digital Marketing|'
    r'Digital Marketing Director|Head of Digital|Digital Director|Head of E-commerce|Head of Ecommerce|'
    r'E-commerce Director|Ecommerce Director|Director of E-commerce|VP of E-commerce|VP E-commerce|'
    r'Head of Growth|Growth Director|VP of Growth|VP Growth|Growth Lead|'
    r'Head of Performance Marketing|Head of Performance|Performance Marketing Director|Performance Lead|'
    r'Head of Acquisition|Head of Paid Media|Head of CRM|CRM Director|Head of Retention|'
    r'Head of Analytics|Analytics Director|Head of Data|Head of CRO|CRO Lead|Head of Brand|Brand Director|'
    r'CEO|Founder|Co-Founder|Owner|Commercial Director|Managing Partner|Managing Director|General Manager|President|'
    r'Директор з маркетингу|Керівник відділу маркетингу|Керівник маркетингу|Маркетинг-директор|'
    r'Керівник діджитал|Керівник e-commerce|Директор з e-commerce|Керівник з розвитку|'
    r'Засновник|Засновниця|Співзасновник|Співзасновниця|Співзасновники|Власник|Власниця|'
    r'Генеральний директор|Комерційний директор|Директорка|Директор|'
    r'Marketingleiter|Marketingleiterin|Leiter Marketing|Leitung Marketing|Leiter Online-Marketing|'
    r'Leiter E-Commerce|Leitung E-Commerce|Leiter Digital|Digitalleiter|Vertriebsleiter|'
    r'Geschäftsführer|Geschäftsführerin|Geschäftsführung|Inhaber|Inhaberin|'
    r'Gründer|Gründerin|Mitgründer|Mitgründerin|Vorstandsvorsitzender|Vorstandsvorsitzende|Bereichsvorstand|Vorstand|'
    r'Directeur Marketing|Directrice Marketing|Responsable Marketing|Directeur Digital|Directeur E-commerce|'
    r'Directeur Commercial|Directrice Commerciale|PDG|Président-Directeur Général|Président|Présidente|'
    r'Directeur Général|Directrice Générale|Gérant|Gérante|Associé Gérant|Fondateur|Fondatrice|Co-fondateur|Co-fondatrice|'
    r'Director de Marketing|Directora de Marketing|Responsable de Marketing|Director Digital|Director de E-commerce|'
    r'Director Comercial|Director General|Directora General|Consejero Delegado|Fundador|Fundadora|Cofundador|Cofundadora|Gerente General|Propietario|Socio Director|'
    r'Direttore Marketing|Responsabile Marketing|Direttore Digitale|Direttore E-commerce|Direttore Commerciale|'
    r'Amministratore Delegato|Amministratore Unico|Direttore Generale|Fondatore|Fondatrice|Co-fondatore|Titolare|'
    r'Marketing Directeur|Hoofd Marketing|Hoofd E-commerce|Hoofd Digital|Commercieel Directeur|'
    r'Algemeen Directeur|Oprichter|Mede-oprichter|Eigenaar|Bestuurder|'
    r'Dyrektor Marketingu|Dyrektor E-commerce|Dyrektor Digital|Dyrektor Handlowy|'
    r'Prezes Zarządu|Wiceprezes Zarządu|Prezes|Właściciel|Właścicielka|Założyciel|Założycielka|Współzałożyciel|Dyrektor Zarządzający|Członek Zarządu|'
    r'Diretor de Marketing|Diretor Digital|Diretor Comercial|Diretor Geral|Diretora Geral|Sócio-Gerente|'
    r'Marknadschef|Försäljningschef|Verkställande direktör|VD|Grundare|Medgrundare|Ägare|'
    r'Markedssjef|Administrerende direktør|Stifter|Medstifter|Ejer|Daglig leder)'
)

UPPER_CHAR_CLASS = r'A-ZА-ЯІЇЄҐÀ-ÖØ-ÞĀĂĄĆĈĊČĎĐĒĔĖĘĚĜĞĠĢĤĦĨĪĬĮİĲĴĶĹĻĽĿŁŃŅŇŊŌŎŐŒŔŖŘŚŜŞŠŢŤŦŨŪŬŮŰŲŴŶŸŹŻŽ'
LOWER_CHAR_CLASS = r'a-zа-яіїєґà-öø-ÿāăąćĉċčďđēĕėęěĝğġģĥħĩīĭįıĳĵķĸĺļľŀłńņňŉŋōŏőœŕŗřśŝşšţťŧũūŭůűųŵŷźżž\’\'-'
LOWER_CHAR_CLASS_NO_HYPHEN = (
    r'a-zа-яіїєґà-öø-ÿāăąćĉċčďđēĕėęěĝğġģĥħĩīĭįıĳĵķĸĺļľŀłńņňŉŋōŏőœŕŗřśŝşšţťŧũūŭůűųŵŷźżž\’\''
)

SINGLE_WORD_PART = rf'[{UPPER_CHAR_CLASS}][{LOWER_CHAR_CLASS_NO_HYPHEN}]{{2,20}}'
HYPHENATED_WORD_PART = (
    rf'{SINGLE_WORD_PART}(?:-[{UPPER_CHAR_CLASS}][{LOWER_CHAR_CLASS_NO_HYPHEN}]{{2,20}})?'
)

NAME_REGEX_PART = (
    rf'({SINGLE_WORD_PART}[ \t]+{SINGLE_WORD_PART}-[{UPPER_CHAR_CLASS}][{LOWER_CHAR_CLASS_NO_HYPHEN}]{{2,20}}'
    rf'|{HYPHENATED_WORD_PART}[ \t]+{SINGLE_WORD_PART}'
    rf'|{SINGLE_WORD_PART}[ \t]+{SINGLE_WORD_PART}[ \t]+{HYPHENATED_WORD_PART})'
)

NAME_BEFORE_ROLE_PATTERN = re.compile(
    rf'\b{NAME_REGEX_PART}[\s,—–\-:|()•]{{1,25}}\b({ROLES_REGEX_PART})\b',
    re.UNICODE
)
ROLE_BEFORE_NAME_PATTERN = re.compile(
    rf'\b({ROLES_REGEX_PART})\b(?:\s+[{UPPER_CHAR_CLASS}{LOWER_CHAR_CLASS}]{{2,20}}){{0,3}}[\s,—–\-:|()•]{{1,20}}{NAME_REGEX_PART}\b',
    re.UNICODE
)
FOP_OWNER_PATTERN = re.compile(
    rf'(?:ФОП|Фізична особа[\s-]підприємець|Einzelunternehmen|Inh\.|Inhaber:?)\s+'
    rf'({HYPHENATED_WORD_PART}[ \t]+{HYPHENATED_WORD_PART})',
    re.UNICODE
)

VERTRETEN_DURCH_PATTERN = re.compile(
    rf'(?:Vertreten\s+durch(?:\s+den\s+Vorstand|\s+die\s+Geschäftsführung|\s+den\s+Aufsichtsrat)?|'
    rf'Vorstandsvorsitzende[r]?|Bereichsvorstand|'
    rf'Geschäftsführer(?:in)?[:\s]|'
    rf'Vorstand(?:smitglied)?[:\s])\s*[:\-–—]?\s*'
    rf'(?:Dr\.\s+|Prof\.\s+)*{NAME_REGEX_PART}',
    re.UNICODE | re.IGNORECASE
)

TESTIMONIAL_TEXT_MARKERS = (
    'відгук', 'відгуки', 'наші клієнти', 'клієнти про нас', 'що кажуть клієнти',
    'testimonial', 'testimonials', 'what our clients say', 'customer stories',
    'client review', 'case study', 'дякуємо команді', 'користуємося сервісом',
    'kundenstimmen', 'das sagen unsere kunden', 'referenzen', 'témoignages',
    'avis clients', 'testimonios', 'opiniones de clientes', 'recensioni',
    'opinie klientów', 'klantervaringen', 'what experts say', 'trusted by'
)

FOREIGN_TESTIMONIAL_NAMES_BLACKLIST = {
    'дієго сільва', 'diego silva', 'roman kohutkevych', 'роман когуткевич',
    'neil patel', 'ніл патель', 'нил патель', 'rand fishkin', 'brian dean', 'gary vaynerchuk'
}

CORPORATE_ENTITY_TOKENS = {
    'capital', 'holding', 'holdings', 'group', 'gruppe', 'gesellschaft', 'konzern',
    'verwaltungs', 'verwaltung', 'beteiligungs', 'beteiligungsgesellschaft', 'stiftung',
    'gmbh', 'mbh', 'ag', 'kg', 'kgaa', 'se', 'ohg', 'gbr', 'ug', 'ev', 'eg',
    'sarl', 'sas', 'sasu', 'sa', 'srl', 'spa', 'sl', 'bv', 'nv', 'ab', 'aps', 'as', 'oy',
    'llc', 'inc', 'ltd', 'plc', 'corp', 'corporation', 'incorporated', 'limited',
    'ventures', 'venture', 'partners', 'investments', 'investment', 'equity', 'fund',
    'bank', 'sparkasse', 'versicherung', 'immobilien', 'logistik', 'logistics',
    'solutions', 'systems', 'technologies', 'technology', 'services', 'service',
    'consulting', 'consultancy', 'media', 'agency', 'agentur', 'digital', 'international',
    'global', 'europe', 'deutschland', 'germany', 'austria', 'switzerland', 'schweiz',
    'commerce', 'retail', 'trading', 'trade', 'handels', 'handel', 'vertriebs',
    'apotheke', 'versandapotheke', 'pharma', 'healthcare', 'medical', 'klinik',
    'bpo', 'gfh', 'premium', 'quality'
}

CITY_NAMES_BLACKLIST = {
    'hamburg', 'berlin', 'münchen', 'muenchen', 'munich', 'frankfurt', 'köln', 'koeln',
    'düsseldorf', 'duesseldorf', 'stuttgart', 'leipzig', 'dresden', 'hannover', 'bremen',
    'nürnberg', 'nuremberg', 'essen', 'dortmund', 'bonn', 'mannheim', 'karlsruhe',
    'aachen', 'heerlen', 'venlo', 'gütersloh', 'guetersloh', 'walldorf', 'herzogenaurach',
    'wien', 'vienna', 'zürich', 'zurich', 'geneva', 'genf', 'basel', 'bern',
    'london', 'manchester', 'birmingham', 'edinburgh', 'glasgow', 'bristol', 'leeds',
    'paris', 'lyon', 'marseille', 'lille', 'roubaix', 'bordeaux', 'nantes', 'toulouse',
    'madrid', 'barcelona', 'valencia', 'sevilla', 'bilbao', 'rome', 'roma', 'milan', 'milano',
    'turin', 'torino', 'bologna', 'florence', 'firenze', 'naples', 'napoli',
    'amsterdam', 'rotterdam', 'utrecht', 'eindhoven', 'the hague', 'den haag', 'tilburg',
    'brussels', 'bruxelles', 'antwerp', 'antwerpen', 'ghent', 'gent',
    'stockholm', 'gothenburg', 'göteborg', 'malmö', 'malmo', 'oslo', 'bergen',
    'copenhagen', 'københavn', 'aarhus', 'helsinki', 'espoo', 'tampere',
    'lisbon', 'lisboa', 'porto', 'warsaw', 'warszawa', 'krakow', 'kraków', 'wroclaw',
    'wrocław', 'poznan', 'poznań', 'gdansk', 'gdańsk', 'lodz', 'łódź', 'katowice',
    'prague', 'praha', 'brno', 'budapest', 'bucharest', 'bucuresti', 'cluj', 'dublin', 'athens',
    'kyiv', 'kiev', 'lviv', 'kharkiv', 'odesa', 'odessa', 'dnipro', 'vinnytsia', 'zaporizhzhia',
    'київ', 'львів', 'харків', 'одеса', 'дніпро', 'вінниця', 'запоріжжя',
    'new york', 'los angeles', 'chicago', 'houston', 'phoenix', 'philadelphia',
    'san antonio', 'san diego', 'dallas', 'austin', 'san jose', 'san francisco',
    'seattle', 'denver', 'boston', 'atlanta', 'miami', 'katy', 'irving', 'plano',
    'wilmington', 'dover', 'delaware', 'california', 'texas', 'florida', 'limassol', 'nicosia',
    'latin', 'america', 'americas', 'north', 'south', 'central', 'eastern', 'western',
    'northern', 'southern', 'asia', 'pacific', 'apac', 'emea', 'latam', 'middle', 'east',
    'africa', 'ukraina', 'ukraine', 'poland', 'polska', 'france', 'spain', 'italia', 'italy',
    'nederland', 'netherlands', 'belgium', 'nordic', 'nordics', 'baltics', 'baltic'
}

UI_ACTION_WORDS_BLACKLIST = {
    'читати', 'детальніше', 'дивитися', 'дивитись', 'переглянути', 'написати',
    'зв’язатися', 'звязатися', 'автор', 'спікер', 'експерт', 'блог', 'стаття',
    'команда', 'кейс', 'відгук', 'клієнт', 'партнер', 'модератор', 'ведучий',
    'новини', 'архів', 'прес-реліз', 'пресреліз', 'кар’єра', 'вакансії',
    'read', 'more', 'view', 'author', 'speaker', 'expert', 'blog', 'article',
    'client', 'building', 'link', 'seo', 'ppc', 'smm', 'growth', 'team', 'about',
    'news', 'archive', 'archives', 'newsroom', 'pressroom', 'editorial', 'update',
    'updates', 'release', 'releases', 'report', 'reports', 'story', 'stories',
    'spotlight', 'featured', 'overview', 'careers', 'career', 'vacancy', 'vacancies',
    'ai', 'transformation', 'automation', 'platform', 'agent', 'agents', 'intelligence', 'generative',
    'mehr', 'weiterlesen', 'kontakt', 'impressum', 'lire', 'suite', 'ver', 'más',
    'immer', 'schritt', 'voraus', 'überblick', 'ueberblick', 'themen', 'karriere',
    'premium', 'quality', 'best', 'top', 'original', 'official', 'exclusive', 'standard',
    'luxury', 'high', 'super', 'ultra', 'smart', 'pro', 'plus', 'max', 'prime',
    'message', 'direct', 'search', 'key', 'web', 'solar', 'content', 'interesting',
    'voyage', 'maiden', 'demo', 'sample', 'trial', 'free', 'start', 'get', 'book',
    'schedule', 'request', 'sofern', 'sie', 'ihre', 'ihr', 'mitglied', 'kunde',
    'kundin', 'nutzer', 'verbraucher', 'stammkarte'
}

DEPARTMENT_PREFIX_BLACKLIST = {
    'compliance', 'sustainability', 'communications', 'communication', 'corporate',
    'legal', 'finance', 'investor', 'relations', 'human', 'resources', 'public',
    'affairs', 'customer', 'experience', 'product', 'operations', 'marketing',
    'sales', 'support', 'service', 'press', 'media', 'group', 'holding', 'retail',
    'commerce', 'fashion', 'technology', 'innovation', 'governance', 'responsibility',
    'nachhaltigkeit', 'strategie', 'verantwortung', 'aufsichtsrat', 'aufsichtsrats',
    'aufsichtsratsvorsitzender', 'ehrenvorsitzender', 'gesellschafterrat',
    'gesellschafterrats', 'gesellschafterversammlung', 'gesellschafter',
    'gesellschafterin', 'gesellschafterinnen', 'stiftungsrat', 'kuratorium',
    'vorstand', 'vorstandsvorsitzender', 'vorstandsvorsitzende', 'bereichsvorstand',
    'beirat', 'presse', 'kommunikation', 'datenschutz', 'unternehmenskommunikation',
    'recht', 'finanzen', 'personal', 'einkauf', 'vertrieb', 'logistik', 'konzern',
    'gruppe', 'unternehmen', 'immer', 'durabilité', 'stratégie', 'responsabilité',
    'sostenibilità', 'strategia', 'responsabilità', 'comunicazione', 'stampa',
    'laadpalen', 'zonnepanelen', 'energie', 'installatie', 'regional', 'national'
}
DEPARTMENT_PREFIX_BLACKLIST.update(CORPORATE_ENTITY_TOKENS)

ROLE_TOKEN_BLACKLIST = {
    'officer', 'director', 'manager', 'president', 'chief', 'head', 'lead',
    'partner', 'chairman', 'executive', 'founder', 'cofounder', 'co-founder', 'founders',
    'owner', 'vice', 'deputy', 'general', 'commercial', 'marketing', 'digital',
    'ceo', 'cmo', 'cto', 'coo', 'cfo', 'vp', 'svp', 'avp', 'admin', 'editor',
    'директор', 'директорка', 'керівник', 'керівниця', 'начальник', 'президент',
    'засновник', 'засновниця', 'співзасновник', 'співзасновниця', 'власник',
    'власниця', 'голова', 'заступник', 'менеджер', 'партнер', 'ректор', 'декан',
    'керівники', 'менеджери', 'директори', 'засновники', 'співробітники', 'власники',
    'executives', 'managers', 'directors', 'employees', 'owners',
    'leitung', 'führungskräfte', 'dirigeants', 'directivos', 'dirigenti', 'bestuurders',
    'geschäftsführer', 'geschäftsführerin', 'geschäftsführung', 'inhaber', 'inhaberin',
    'gründer', 'gründerin', 'mitgründer', 'vorstand', 'vorstandsvorsitzender',
    'vorstandsvorsitzende', 'bereichsvorstand', 'aufsichtsratsvorsitzender',
    'gesellschafterrat', 'gesellschafterrats', 'vorsitzender', 'vorsitzende',
    'marketingleiter', 'vertriebsleiter',
    'pdg', 'président', 'présidente', 'directeur', 'directrice', 'gérant', 'gérante',
    'fondateur', 'fondatrice', 'responsable', 'fundador', 'fundadora', 'gerente',
    'propietario', 'amministratore', 'direttore', 'fondatore', 'titolare',
    'oprichter', 'eigenaar', 'bestuurder', 'prezes', 'właściciel', 'założyciel',
    'dyrektor', 'członek', 'zarządu', 'diretor', 'vd', 'grundare', 'ägare',
    'marknadschef', 'stifter', 'ejer'
}
ROLE_TOKEN_BLACKLIST.update(UI_ACTION_WORDS_BLACKLIST)
ROLE_TOKEN_BLACKLIST.update(DEPARTMENT_PREFIX_BLACKLIST)
ROLE_TOKEN_BLACKLIST.update(CITY_NAMES_BLACKLIST)
ROLE_TOKEN_BLACKLIST.update(CORPORATE_ENTITY_TOKENS)

ROLE_WORDS_IN_CONTEXT = (
    'manager', 'менеджер', 'sales', 'sales manager', 'director', 'директор',
    'head', 'керівник', 'specialist', 'спеціаліст', 'lead', 'лід', 'recruiter',
    'hr', 'account', 'координатор', 'coordinator', 'partner', 'партнер',
    'департамент', 'відділ', 'department', 'division', 'team', 'маркетинг',
    'marketing', 'pr', 'communications', 'комунікац', 'b2b', 'support', 'підтримк',
    'vertrieb', 'einkauf', 'geschäftsführung', 'leitung', 'ansprechpartner',
    'commercial', 'ventes', 'ventas', 'vendite', 'sprzedaż', 'dział', 'verkoop',
    'marknad', 'försäljning', 'salg'
)

ROLE_NORMALIZATION_MAP = {
    'cmo': 'Chief Marketing Officer (CMO)',
    'chief marketing officer': 'Chief Marketing Officer (CMO)',
    'vp marketing': 'VP of Marketing',
    'vp of marketing': 'VP of Marketing',
    'svp marketing': 'SVP of Marketing',
    'svp of marketing': 'SVP of Marketing',
    'директор з маркетингу': 'Chief Marketing Officer (CMO)',
    'маркетинг-директор': 'Chief Marketing Officer (CMO)',
    'керівник відділу маркетингу': 'Head of Marketing',
    'керівник маркетингу': 'Head of Marketing',
    'керівник діджитал': 'Head of Digital',
    'керівник e-commerce': 'Head of E-commerce',
    'директор з e-commerce': 'E-commerce Director',
    'керівник з розвитку': 'Head of Growth',
    'head of marketing': 'Head of Marketing',
    'marketing director': 'Marketing Director',
    'director of marketing': 'Marketing Director',
    'marketingleiter': 'Head of Marketing',
    'marketingleiterin': 'Head of Marketing',
    'leiter marketing': 'Head of Marketing',
    'leitung marketing': 'Head of Marketing',
    'leiter online-marketing': 'Head of Digital',
    'leiter e-commerce': 'Head of E-commerce',
    'leitung e-commerce': 'Head of E-commerce',
    'leiter digital': 'Head of Digital',
    'digitalleiter': 'Head of Digital',
    'directeur marketing': 'Marketing Director',
    'directrice marketing': 'Marketing Director',
    'responsable marketing': 'Head of Marketing',
    'directeur digital': 'Head of Digital',
    'directeur e-commerce': 'E-commerce Director',
    'director de marketing': 'Marketing Director',
    'directora de marketing': 'Marketing Director',
    'responsable de marketing': 'Head of Marketing',
    'director digital': 'Head of Digital',
    'director de e-commerce': 'E-commerce Director',
    'direttore marketing': 'Marketing Director',
    'responsabile marketing': 'Head of Marketing',
    'direttore digitale': 'Head of Digital',
    'direttore e-commerce': 'E-commerce Director',
    'marketing directeur': 'Marketing Director',
    'hoofd marketing': 'Head of Marketing',
    'hoofd e-commerce': 'Head of E-commerce',
    'hoofd digital': 'Head of Digital',
    'dyrektor marketingu': 'Marketing Director',
    'dyrektor e-commerce': 'E-commerce Director',
    'dyrektor digital': 'Head of Digital',
    'diretor de marketing': 'Marketing Director',
    'diretor digital': 'Head of Digital',
    'marknadschef': 'Head of Marketing',
    'markedssjef': 'Head of Marketing',
    'head of e-commerce': 'Head of E-commerce',
    'head of ecommerce': 'Head of E-commerce',
    'e-commerce director': 'E-commerce Director',
    'ecommerce director': 'E-commerce Director',
    'director of e-commerce': 'E-commerce Director',
    'vp of e-commerce': 'E-commerce Director',
    'vp e-commerce': 'E-commerce Director',
    'head of growth': 'Head of Growth',
    'growth director': 'Head of Growth',
    'vp of growth': 'Head of Growth',
    'vp growth': 'Head of Growth',
    'growth lead': 'Head of Growth',
    'head of digital': 'Head of Digital',
    'head of digital marketing': 'Head of Digital',
    'digital marketing director': 'Head of Digital',
    'digital director': 'Head of Digital',
    'head of performance marketing': 'Performance Marketing Lead',
    'head of performance': 'Performance Marketing Lead',
    'performance marketing director': 'Performance Marketing Lead',
    'performance lead': 'Performance Marketing Lead',
    'head of acquisition': 'Head of Growth / Acquisition',
    'head of paid media': 'Performance Marketing Lead',
    'head of crm': 'Head of CRM & Retention',
    'crm director': 'Head of CRM & Retention',
    'head of retention': 'Head of CRM & Retention',
    'head of analytics': 'Head of Analytics / Data',
    'analytics director': 'Head of Analytics / Data',
    'head of data': 'Head of Analytics / Data',
    'head of cro': 'Head of CRO / Conversion',
    'cro lead': 'Head of CRO / Conversion',
    'head of brand': 'Brand Director',
    'brand director': 'Brand Director',
    'ceo': 'Chief Executive Officer (CEO)',
    'генеральний директор': 'Chief Executive Officer (CEO)',
    'директор': 'Managing Director / CEO',
    'директорка': 'Managing Director / CEO',
    'general manager': 'General Manager',
    'managing director': 'Managing Director / CEO',
    'managing director (geschäftsführer)': 'Managing Director / CEO (Geschäftsführer)',
    'managing director (geschäftsführerin)': 'Managing Director / CEO (Geschäftsführerin)',
    'geschäftsführer': 'Managing Director / CEO (Geschäftsführer)',
    'geschäftsführerin': 'Managing Director / CEO (Geschäftsführerin)',
    'geschäftsführung': 'Managing Director / CEO (Geschäftsführung)',
    'vorstandsvorsitzender': 'Chief Executive Officer (CEO)',
    'vorstandsvorsitzende': 'Chief Executive Officer (CEO)',
    'bereichsvorstand': 'Executive Board / CEO',
    'vorstand': 'Executive Board / CEO (Vorstand)',
    'executive board member (vorstand)': 'Executive Board / CEO (Vorstand)',
    'aufsichtsratsvorsitzender': 'Chairman of the Supervisory Board',
    'pdg': 'Chief Executive Officer (CEO)',
    'président-directeur général': 'Chief Executive Officer (CEO)',
    'president': 'President',
    'président': 'President / CEO',
    'présidente': 'President / CEO',
    'directeur général': 'Managing Director / CEO',
    'directrice générale': 'Managing Director / CEO',
    'gérant': 'Managing Director / CEO',
    'gérante': 'Managing Director / CEO',
    'associé gérant': 'Managing Partner',
    'director general': 'Managing Director / CEO',
    'directora general': 'Managing Director / CEO',
    'consejero delegado': 'Chief Executive Officer (CEO)',
    'gerente general': 'General Manager',
    'socio director': 'Managing Partner',
    'amministratore delegato': 'Chief Executive Officer (CEO)',
    'amministratore unico': 'Managing Director / CEO',
    'direttore generale': 'Managing Director / CEO',
    'algemeen directeur': 'Managing Director / CEO',
    'bestuurder': 'Board Member / Managing Director',
    'prezes zarządu': 'Chief Executive Officer (CEO)',
    'wiceprezes zarządu': 'Vice President / Executive',
    'prezes': 'President / CEO',
    'dyrektor zarządzający': 'Managing Director / CEO',
    'członek zarządu': 'Board Member',
    'diretor geral': 'Managing Director / CEO',
    'diretora geral': 'Managing Director / CEO',
    'sócio-gerente': 'Managing Partner',
    'verkställande direktör': 'Chief Executive Officer (CEO)',
    'vd': 'Chief Executive Officer (CEO)',
    'administrerende direktør': 'Managing Director / CEO',
    'daglig leder': 'Managing Director / CEO',
    'founder': 'Founder',
    'founders': 'Co-Founder',
    'засновник': 'Founder',
    'засновниця': 'Founder',
    'gründer': 'Founder',
    'gründerin': 'Founder',
    'fondateur': 'Founder',
    'fondatrice': 'Founder',
    'fundador': 'Founder',
    'fundadora': 'Founder',
    'fondatore': 'Founder',
    'oprichter': 'Founder',
    'założyciel': 'Founder',
    'założycielka': 'Founder',
    'grundare': 'Founder',
    'stifter': 'Founder',
    'co-founder': 'Co-Founder',
    'співзасновник': 'Co-Founder',
    'співзасновниця': 'Co-Founder',
    'співзасновники': 'Co-Founder',
    'mitgründer': 'Co-Founder',
    'mitgründerin': 'Co-Founder',
    'co-fondateur': 'Co-Founder',
    'co-fondatrice': 'Co-Founder',
    'cofundador': 'Co-Founder',
    'cofundadora': 'Co-Founder',
    'co-fondatore': 'Co-Founder',
    'mede-oprichter': 'Co-Founder',
    'współzałożyciel': 'Co-Founder',
    'medgrundare': 'Co-Founder',
    'medstifter': 'Co-Founder',
    'owner': 'Owner',
    'власник': 'Owner',
    'власниця': 'Owner',
    'inhaber': 'Owner',
    'inhaberin': 'Owner',
    'propietario': 'Owner',
    'titolare': 'Owner',
    'eigenaar': 'Owner',
    'właściciel': 'Owner',
    'właścicielka': 'Owner',
    'ägare': 'Owner',
    'ejer': 'Owner',
    'commercial director': 'Commercial Director',
    'комерційний директор': 'Commercial Director',
    'vertriebsleiter': 'Commercial Director',
    'directeur commercial': 'Commercial Director',
    'directrice commerciale': 'Commercial Director',
    'director comercial': 'Commercial Director',
    'direttore commerciale': 'Commercial Director',
    'commercieel directeur': 'Commercial Director',
    'dyrektor handlowy': 'Commercial Director',
    'diretor comercial': 'Commercial Director',
    'försäljningschef': 'Commercial Director',
    'managing partner': 'Managing Partner'
}

STOP_NAME_WORDS = {
    'Інтернет', 'Магазин', 'Онлайн', 'Бренд', 'Компанія', 'Агентство', 'Агенція',
    'Політика', 'Конфіденційності', 'Умови', 'Доставка', 'Оплата', 'Контакти',
    'Кабінет', 'Каталог', 'Колекція', 'Україна', 'Київ', 'Львів', 'Privacy',
    'Policy', 'Terms', 'Conditions', 'Customer', 'Service', 'Support', 'Contact',
    'About', 'Company', 'Digital', 'Marketing', 'Agency', 'Online', 'Store',
    'LinkedIn', 'Profile', 'View', 'Український', 'Перший', 'Жіночий', 'Official',
    'Наші', 'Ваші', 'Нова', 'Повна', 'Більше', 'Меню', 'Головна', 'Сторінка',
    'Публічна', 'Оферта', 'Договір', 'Персональних', 'Даних', 'Захисту', 'Права',
    'Читати', 'Детальніше', 'Дивитися', 'Переглянути', 'Автор', 'Спікер', 'Експерт',
    'Новини', 'Архів', 'Прес-реліз', 'Пресреліз', 'Вакансії',
    'News', 'Archive', 'Archives', 'Newsroom', 'Pressroom', 'Editorial', 'Update',
    'Updates', 'Release', 'Releases', 'Report', 'Reports', 'Story', 'Stories',
    'Spotlight', 'Featured', 'Overview', 'Careers', 'Career', 'Vacancy', 'Vacancies',
    'AI', 'Transformation', 'Automation', 'Platform', 'Agent', 'Agents', 'Intelligence', 'Generative',
    'Building', 'Link', 'Кейс', 'Відгук', 'Стаття',
    'Керівники', 'Менеджери', 'Директори', 'Засновники', 'Співробітники',
    'Executives', 'Managers', 'Directors', 'Founders', 'Employees',
    'Leitung', 'Führungskräfte', 'Dirigeants', 'Directivos', 'Dirigenti', 'Bestuurders',
    'Impressum', 'Datenschutz', 'Haftungsausschluss', 'Handelsregister', 'Amtsgericht',
    'Umsatzsteuer', 'Steuernummer', 'Verbraucherstreitbeilegung', 'Streitschlichtung',
    'Mentions', 'Légales', 'Politique', 'Confidentialité', 'Conditions', 'Générales',
    'Aviso', 'Legal', 'Privacidad', 'Términos', 'Condiciones', 'Sociedad', 'Limitada',
    'Informativa', 'Sulla', 'Partita', 'Regulamin', 'Polityka', 'Prywatności',
    'Spółka', 'ZOO', 'GmbH', 'AG', 'KG', 'OHG', 'GbR', 'UG', 'SARL', 'SAS', 'SASU',
    'BV', 'NV', 'AB', 'ApS', 'AS', 'Oy', 'SRL', 'SPA', 'SL',
    'Compliance', 'Sustainability', 'Communications', 'Communication', 'Corporate',
    'Finance', 'Investor', 'Relations', 'Human', 'Resources', 'Public', 'Affairs',
    'Experience', 'Product', 'Operations', 'Group', 'Holding', 'Retail', 'Commerce',
    'Fashion', 'Management', 'Board', 'Committee', 'Council', 'Division', 'Solutions',
    'Nachhaltigkeit', 'Strategie', 'Verantwortung', 'Aufsichtsrat', 'Aufsichtsrats',
    'Gesellschafterrat', 'Gesellschafterrats', 'Gesellschafterversammlung',
    'Stiftungsrat', 'Kuratorium', 'Ehrenvorsitzender', 'Vorstand', 'Bereichsvorstand',
    'Beirat', 'Presse', 'Kommunikation', 'Unternehmenskommunikation', 'Recht',
    'Finanzen', 'Personal', 'Einkauf', 'Immer', 'Schritt', 'Voraus', 'Konzern',
    'Gruppe', 'Unternehmen', 'Überblick', 'Themen', 'Karriere', 'Zukunft',
    'Durabilité', 'Stratégie', 'Responsabilité', 'Presse', 'Groupe', 'Entreprise',
    'Sostenibilità', 'Strategia', 'Responsabilità', 'Comunicazione', 'Stampa', 'Gruppo',
    'Hamburg', 'Berlin', 'München', 'Muenchen', 'Munich', 'Frankfurt', 'Köln', 'Koeln',
    'Düsseldorf', 'Duesseldorf', 'Stuttgart', 'Leipzig', 'Dresden', 'Hannover', 'Bremen',
    'Nürnberg', 'Nuremberg', 'Wien', 'Vienna', 'Zürich', 'Zurich', 'London', 'Paris',
    'Madrid', 'Barcelona', 'Rome', 'Roma', 'Milan', 'Milano', 'Amsterdam', 'Rotterdam',
    'Brussels', 'Stockholm', 'Oslo', 'Copenhagen', 'Helsinki', 'Lisbon', 'Warsaw',
    'Warszawa', 'Prague', 'Praha', 'Budapest', 'Kyiv', 'Kiev', 'Lviv', 'Kharkiv', 'Odesa',
    'Katy', 'Austin', 'Dallas', 'Houston', 'Capital', 'Gesellschaft', 'Verwaltungs',
    'Verwaltung', 'Beteiligungs', 'BPO', 'GFH',
    'Premium', 'Quality', 'Best', 'Top', 'Original', 'Exclusive', 'Standard', 'Luxury',
    'Latin', 'America', 'Americas', 'North', 'South', 'Central', 'Eastern', 'Western',
    'Northern', 'Southern', 'Asia', 'Pacific', 'Middle', 'East', 'Africa', 'Global',
    'National', 'Regional', 'Europe', 'European',
    'Message', 'Direct', 'Search', 'Key', 'Web', 'Solar', 'Content', 'Interesting',
    'Voyage', 'Maiden', 'Demo', 'Sample', 'Trial', 'Free', 'Start', 'Get', 'Book',
    'Schedule', 'Request', 'Sofern', 'Sie', 'Ihre', 'Ihr', 'Mitglied', 'Kunde',
    'Kundin', 'Nutzer', 'Verbraucher', 'Stammkarte'
}

UA_TO_LATIN = {
    'а': 'a', 'б': 'b', 'в': 'v', 'г': 'h', 'ґ': 'g', 'д': 'd', 'е': 'e',
    'є': 'ye', 'ж': 'zh', 'з': 'z', 'и': 'y', 'і': 'i', 'ї': 'yi', 'й': 'y',
    'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n', 'о': 'o', 'п': 'p', 'р': 'r',
    'с': 's', 'т': 't', 'у': 'u', 'ф': 'f', 'х': 'kh', 'ц': 'ts', 'ч': 'ch',
    'ш': 'sh', 'щ': 'shch', 'ь': '', 'ю': 'yu', 'я': 'ya',
    'ы': 'y', 'э': 'e', 'ъ': '', 'ё': 'yo',
    'ś': 's', 'ć': 'c', 'ł': 'l', 'ń': 'n', 'ą': 'a', 'ę': 'e', 'ź': 'z', 'ż': 'z', 'ó': 'o',
    'ä': 'ae', 'ö': 'oe', 'ü': 'ue', 'ß': 'ss',
    'č': 'c', 'ď': 'd', 'ě': 'e', 'ň': 'n', 'ř': 'r', 'š': 's', 'ť': 't', 'ů': 'u', 'ž': 'z', 'ý': 'y',
    'á': 'a', 'à': 'a', 'â': 'a', 'ã': 'a', 'å': 'a', 'æ': 'ae',
    'ç': 'c', 'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
    'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i',
    'ñ': 'n', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ø': 'o',
    'ú': 'u', 'ù': 'u', 'û': 'u', 'ÿ': 'y',
    'ă': 'a', 'ș': 's', 'ț': 't', 'ş': 's', 'ţ': 't', 'ğ': 'g', 'ı': 'i',
    '\'': '', '’': ''
}

JUNK_EMAIL_DOMAINS = {
    'sentry.io', 'wixpress.com', 'example.com', 'domain.com', 'test.com',
    'email.com', 'yoursite.com', 'yourdomain.com', 'company.com', 'website.com',
    'sentry.wixpress.com', 'godaddy.com', 'sentry-next.wixpress.com',
    'wordpress.org', 'w3.org', 'schema.org', 'googleusercontent.com',
    'cloudflare.com', 'shopify.com', 'mysite.com', 'sample.com', 'mail.ru',
    'atlassian.net', 'janesbakery.com', 'sentry.softwear.co'
}

PUBLIC_WEBMAIL_DOMAINS = {
    'gmail.com', 'ukr.net', 'icloud.com', 'outlook.com', 'hotmail.com',
    'yahoo.com', 'proton.me', 'protonmail.com', 'gmx.de', 'gmx.net',
    'web.de', 't-online.de', 'orange.fr', 'wanadoo.fr', 'free.fr',
    'libero.it', 'wp.pl', 'onet.pl', 'interia.pl', 'o2.pl', 'seznam.cz'
}

INVALID_EMAIL_TLDS = {
    'official', 'page', 'button', 'wrapper', 'container', 'png', 'jpg',
    'jpeg', 'svg', 'webp', 'js', 'css', 'html', 'php', 'json'
}

EU_GDPR_TLDS = (
    '.eu', '.de', '.fr', '.it', '.es', '.nl', '.pl', '.at', '.be', '.se',
    '.dk', '.fi', '.ie', '.pt', '.cz', '.ro', '.hu', '.sk', '.bg', '.hr',
    '.lt', '.lv', '.ee', '.si', '.lu', '.mt', '.cy', '.gr', '.ch', '.no', '.is', '.uk', '.co.uk'
)

KNOWN_JURISDICTION_HINTS: dict[str, str] = {
    'bol.com': 'EU_EEA_GDPR',
    'liki24.com': 'UA_PDP',
    'asos.com': 'UK_GDPR',
    'ottogroup.com': 'EU_EEA_GDPR',
    'adidas.com': 'EU_EEA_GDPR',
    'hugoboss.com': 'EU_EEA_GDPR',
    'wefox.com': 'EU_EEA_GDPR',
    'snipes.de': 'EU_EEA_GDPR',
    'zooplus.de': 'EU_EEA_GDPR',
    'flaschenpost.de': 'EU_EEA_GDPR',
    'ringostat.com': 'UA_PDP',
    'macpaw.com': 'UA_PDP',
    'readdle.com': 'UA_PDP',
    'cher17.com': 'UA_PDP',
    'ajax.systems': 'UA_PDP',
    'monobank.ua': 'UA_PDP',
    'silpo.ua': 'UA_PDP',
    'intertop.ua': 'UA_PDP',
    'rozetka.com.ua': 'UA_PDP',
    'zalando.de': 'EU_EEA_GDPR',
    'otto.de': 'EU_EEA_GDPR',
    'aboutyou.de': 'EU_EEA_GDPR',
    'docmorris.de': 'EU_EEA_GDPR',
    'coolblue.nl': 'EU_EEA_GDPR',
    'laredoute.fr': 'EU_EEA_GDPR',
    'unicredit.it': 'EU_EEA_GDPR',
    'gymshark.com': 'UK_GDPR',
    'allbirds.com': 'US_CAN_SPAM',
}

JUNK_EMAIL_LOCALS = {
    'test', 'testing', 'example', 'user', 'username', 'name', 'firstname',
    'lastname', 'yourname', 'youremail', 'email', 'mail', 'sample', 'demo',
    'foo', 'bar', 'admin', 'root', 'webmaster', 'postmaster', 'hostmaster',
    'abuse', 'noreply', 'no-reply', 'donotreply', 'do-not-reply', 'mailer-daemon',
    'xxx', 'abc', '123', 'null', 'none', 'undefined', 'u002f', 'u003e', 'u003c', 'jira',
    'newsletter', 'newsletters', 'unsubscribe', 'mailer', 'bounce', 'bounces'
}

JUNK_EXTENSIONS = (
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.avif',
    '.js', '.css', '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3',
    '.pdf', '.zip', '.rar', '.xml', '.json', '.docx', '.xlsx'
)

MARKETING_EXEC_PREFIXES = (
    'marketing', 'cmo', 'digital', 'growth', 'ecommerce', 'e-commerce',
    'performance', 'ppc', 'seo', 'analytics', 'ceo', 'founder', 'owner',
    'geschaeftsfuehrung', 'geschäftsführung', 'vorstand', 'leitung',
    'direction', 'gerance', 'direccion', 'direzione', 'directie',
    'zarzad', 'prezes', 'marknad', 'werbung', 'reklama', 'mercadeo'
)
B2B_PARTNERSHIP_PREFIXES = (
    'partner', 'partners', 'partnerships', 'b2b', 'bizdev', 'bd', 'commercial',
    'corporate', 'corpcom', 'deals', 'tender', 'tenders', 'enterprise', 'corp',
    'kooperation', 'kooperationen', 'partenariat', 'partenariats', 'wspolpraca',
    'samenwerking', 'parcerias', 'alianzas', 'convenios', 'przetargi',
    'partnerwerden', 'affiliate', 'affiliates', 'new-business', 'newbusiness', 'newbiz'
)
WHOLESALE_MERCH_PREFIXES = (
    'wholesale', 'whsl', 'opt', 'orders', 'sales', 'sale', 'supply', 'procurement', 'buyer',
    'vertrieb', 'verkauf', 'einkauf', 'grosshandel', 'ventes', 'achats',
    'ventas', 'compras', 'mayorista', 'vendite', 'acquisti', 'sprzedaz',
    'hurt', 'hurtownia', 'zamowienia', 'verkoop', 'inkoop', 'salg', 'inkop', 'forsaljning'
)
INFLUENCER_PREFIXES = (
    'gteam', 'creator', 'creators', 'influencer', 'influencers', 'gifting',
    'collab', 'collabs', 'ambassador', 'ambassadors', 'ugc', 'talent', 'talents'
)
GENERAL_OFFICE_PREFIXES = (
    'info', 'contact', 'hello', 'hi', 'office', 'team', 'business',
    'company', 'general', 'mail', 'kontakt', 'hallo', 'welcome', 'inquiries',
    'enquiry', 'reception', 'secretariat', 'admin', 'kans', 'kanc', 'manager',
    'biuro', 'sekretariat', 'kancelaria', 'zentrale', 'buero', 'poststelle',
    'accueil', 'bonjour', 'contacto', 'hola', 'atencion', 'administracion',
    'contatti', 'segreteria', 'kantoor', 'administratie', 'kontor', 'post', 'firmapost'
)
DEPARTMENT_OR_ADMISSIONS_PREFIXES = (
    'vstup', 'admissions', 'admission', 'dekanat', 'rector', 'rectorate',
    'department', 'faculty', 'edu', 'study', 'courses', 'academy',
    'booking', 'reservation', 'delivery', 'logistics', 'export', 'import',
    'logistik', 'versand', 'expedition', 'logistica', 'logistyka', 'magazyn',
    'institutionen', 'behoerden', 'publicsector', 'acquiring', 'program', 'speakers'
)
SUPPORT_PREFIXES = (
    'support', 'supportua', 'supportyo', 'help', 'service', 'care', 'customerservice',
    'customercare', 'consumercare', 'questions', 'client', 'clients', 'shop', 'store',
    'hotline', 'callcenter', 'kundenservice', 'kundendienst', 'kundenbetreuung',
    'hilfe', 'reklamation', 'serviceclient', 'sav', 'soporte', 'atencionalcliente',
    'ayuda', 'assistenza', 'servizioclienti', 'pomoc', 'reklamacje', 'bok',
    'klantenservice', 'kundeservice', 'kundtjanst'
)
PR_MEDIA_PREFIXES = (
    'pr', 'press', 'media', 'comms', 'communications', 'ads', 'collab', 'brand',
    'events', 'insight', 'insights', 'research', 'presse', 'medien', 'redaktion',
    'stampa', 'prensa', 'prasa', 'pers'
)
LOW_PRIORITY_PREFIXES = (
    'privacy', 'privacyrequest', 'legal', 'notices', 'notice', 'legalnotices',
    'datenschutz', 'data', 'datarequest', 'dataprotection', 'dpo', 'compliance',
    'finmonitoring', 'monitoring', 'ofrequest', 'aml', 'kyc', 'sanctions', 'fraud',
    'antifraud', 'risk', 'audit',
    'productcompliance', 'productsafety', 'product-safety', 'produktsicherheit', 'recall',
    'impressum',
    'arenda', 'orenda', 'rent', 'lease', 'leasing', 'realestate', 'immobilien',
    'property', 'premises', 'revocation', 'widerruf', 'cancellation', 'storno',
    'gdpr', 'billing', 'invoice', 'invoices', 'accounting', 'finance',
    'jobs', 'careers', 'job', 'hr', 'recruiting', 'security', 'copyright', 'dmca', 'jira',
    'bewerbung', 'karriere', 'personal', 'buchhaltung', 'rechnung', 'rechnungen',
    'recrutement', 'rh', 'comptabilite', 'facturation', 'rrhh', 'empleo',
    'facturacion', 'contabilita', 'lavoraconnoi', 'rekrutacja', 'kadry', 'ksiegowosc',
    'faktury', 'vacatures', 'facturatie', 'administracja', 'inspektor', 'iod', 'rodo',
    'dsa', 'dsaconcerns', 'dsa.concerns', 'concerns', 'regulator', 'regulatory',
    'compliancereport', 'compliance-report', 'dsareport', 'dsa-report',
    'barrierefrei', 'barrierefreiheit', 'accessibility', 'beschwerde',
    'beschwerdemanagement', 'ombudsmann', 'whistleblowing', 'hinweisgeber'
)
REGIONAL_BRANCH_LOCALS = {
    'kyiv', 'kiev', 'lviv', 'odesa', 'odessa', 'kharkiv', 'dnipro',
    'london', 'ny', 'berlin', 'warsaw', 'warszawa', 'krakow', 'wroclaw',
    'munich', 'muenchen', 'hamburg', 'frankfurt', 'vienna', 'wien', 'zurich',
    'paris', 'lyon', 'madrid', 'barcelona', 'milan', 'milano', 'rome', 'roma',
    'amsterdam', 'rotterdam', 'brussels', 'stockholm', 'oslo', 'copenhagen', 'lisbon'
}

NON_PERSON_TOKENS = (
    set(MARKETING_EXEC_PREFIXES)
    | set(B2B_PARTNERSHIP_PREFIXES)
    | set(WHOLESALE_MERCH_PREFIXES)
    | set(INFLUENCER_PREFIXES)
    | set(GENERAL_OFFICE_PREFIXES)
    | set(DEPARTMENT_OR_ADMISSIONS_PREFIXES)
    | set(SUPPORT_PREFIXES)
    | set(PR_MEDIA_PREFIXES)
    | set(LOW_PRIORITY_PREFIXES)
    | REGIONAL_BRANCH_LOCALS
    | {
        'corp', 'department', 'dept', 'official', 'press', 'dsa', 'concerns',
        'regulatory', 'ops', 'whsl', 'laadpalen', 'zonnepanelen', 'energie',
        'installatie', 'impressum', 'productcompliance', 'productsafety',
        'institutionen', 'new', 'request', 'requests', 'bark'
    }
)

B2B_PHONE_KEYWORDS = (
    'опт', 'гурт', 'гуртов', 'співпрац', 'партнер', 'корпоратив', 'b2b',
    'wholesale', 'commercial', 'corporate', 'sales', 'business', 'office',
    'офіс', 'відділ продажу', 'закупів', 'дилер', 'hurt', 'buro',
    'vertrieb', 'zentrale', 'geschäftskunden', 'b2b-kunden', 'händler',
    'entreprise', 'professionnels', 'ventas', 'empresas', 'mayoristas',
    'vendite', 'aziende', 'sprzedaż', 'biuro', 'zakupy', 'verkoop', 'zakelijk'
)
RETAIL_PHONE_KEYWORDS = (
    'роздріб', 'роздрібн', 'інтернет-магазин', 'шоурум', 'retail', 'store', 'shop', 'showroom',
    'filiale', 'laden', 'boutique', 'magasin', 'tienda', 'negozio', 'sklep', 'salon', 'winkel'
)

PRIMARY_CONTACT_KEYWORDS = (
    'contact', 'kontakt', 'impressum', 'contatti', 'contacto',
    'get-in-touch', 'contact-information', 'kontakty', 'contacts', 'contact-us',
    'mentions-legales', 'aviso-legal', 'contacteer', 'skontaktuj', 'kontaktujte',
    'fale-conosco', 'kontakta-oss', 'ota-yhteytta'
)
SECONDARY_CONTACT_KEYWORDS = (
    'about', 'uber-uns', 'ueber-uns', 'team', 'komanda', 'company', 'leadership',
    'management', 'founders', 'people', 'executive', 'our-story', 'pro-nas', 'o-nas', 'history', 'brand',
    'wholesale', 'b2b', 'investors', 'oferta', 'offer', 'terms', 'our-services', 'ugoda',
    'qui-sommes-nous', 'a-propos', 'equipe', 'quienes-somos', 'nosotros', 'equipo',
    'chi-siamo', 'over-ons', 'ons-team', 'o-firmie', 'zespol', 'om-oss', 'om-os'
)

CONTACT_ANCHOR_TEXT_KEYWORDS = (
    'contact', 'contact us', 'get in touch', 'support', 'customer care',
    'help center', 'контакти', 'зв\'язатися', 'про нас', 'about us', 'impressum',
    'team', 'leadership', 'our team', 'management', 'команда', 'керівництво',
    'kontakt', 'über uns', 'ueber uns', 'mentions légales', 'contactez-nous',
    'à propos', 'contacto', 'quiénes somos', 'aviso legal', 'contatti',
    'chi siamo', 'over ons', 'skontaktuj się', 'o nas', 'kontakta oss', 'om oss'
)

# v24.5: Enterprise MarTech / Analytics / CDP сигнатури (усунуто false-positive 'sp.js')
AD_AND_ANALYTICS_SIGNATURES = {
    'Meta Pixel': [
        'connect.facebook.net', 'fbevents.js', 'fbq(', 'facebook.com/tr',
        '"facebook pixel"', 'facebook_pixel', 'fb_pixel_id', 'meta pixel'
    ],
    'TikTok Pixel': [
        'analytics.tiktok.com', 'ttq.load', 'ttq.page', 'ttq.track',
        '"tiktok pixel"', 'tiktok_pixel', 'tiktokanalytics'
    ],
    'LinkedIn Insight Tag': [
        'snap.licdn.com', 'li.lms-analytics', '_linkedin_partner_id',
        'linkedin_insight', 'linkedin insight', 'b.licdn.com'
    ],
    'Pinterest Tag': ['s.pinimg.com/ct/core.js', 'pintrk('],
    'Microsoft Clarity': ['clarity.ms/tag/'],
    'Hotjar': ['static.hotjar.com', 'hjsettings'],
    'HubSpot': ['js.hs-scripts.com', 'hs-analytics', 'hbspt.forms'],
    'Intercom': ['widget.intercom.io', 'intercomsettings'],
    'Klaviyo': ['static.klaviyo.com', 'klaviyo.push'],
    'Adobe Analytics': ['assets.adobedtm.com', 'omtrdc.net', 'appmeasurement.js', 'adobelaunch'],
    'Segment': ['cdn.segment.com/analytics.js', 'cdn.segment.io/analytics.js', 'analytics.load('],
    'Tealium': ['tags.tiqcdn.com', 'utag.js', 'utag_data'],
    'Amplitude': ['cdn.amplitude.com', 'api2.amplitude.com', 'amplitude.getinstance'],
    'Mixpanel': ['cdn.mxpnl.com', 'api-js.mixpanel.com', 'mixpanel.init('],
    'Snowplow': ['snowplowanalytics', 'window.snowplow', 'snowplow.js', '/sp.js', 'sp.min.js'],
    'Braze': ['js.appboycdn.com', 'sdk.iad-01.braze.com', 'braze.initialize'],
    'Dynamic Yield': ['cdn.dynamicyield.com', 'cdn-eu.dynamicyield.com'],
    'Optimizely': ['cdn.optimizely.com', 'optimizely.com/js/'],
    'Salesforce Marketing Cloud': ['exacttarget.com', 'collect.igodigital.com', 'et_mc_'],
}

CMS_HTML_ONLY_SIGNATURES = {
    'Shopify': ['cdn.shopify.com', 'shopify.theme', 'shopify-digital-wallet'],
    'WooCommerce': [
        'wp-content/plugins/woocommerce', 'woocommerce-layout',
        'wc-cart-fragments', 'class="woocommerce'
    ],
    'WordPress': ['wp-content/themes/', 'wp-includes/js/'],
    'Webflow': ['data-wf-site', 'data-wf-page'],
    'Wix': ['wixstatic.com', 'wix-warmup-data'],
    'Tilda': ['tildacdn.com', 'tilda-blocks'],
    'Squarespace': ['static1.squarespace.com', 'squarespace-cdn.com']
}

COOKIE_CONSENT_MARKERS = (
    'cookiebot', 'onetrust', 'cookiefirst', 'usercentrics', 'complianz',
    'cookieyes', 'didomi', 'pandectes', 'shopify.customerprivacy',
    'shopify-pc__banner', 'consent-banner', 'cookie-consent', 'osano', 'trustarc', 'iubenda',
    'borlabs-cookie', 'real-cookie-banner', 'tarteaucitron', 'axeptio', 'quantcast'
)

SOCIAL_BAD_SEGMENTS = {
    'sharer', 'sharer.php', 'share', 'intent', 'plugins', 'status', 'posts',
    'photos', 'videos', 'tr', 'dialog', 'p', 'reel', 'reels', 'stories',
    'explore', 'watch', 'groups', 'events', 'marketplace', 'gaming',
    'business', 'partner-directory', 'ads', 'help', 'policies', 'privacy',
    'legal', 'login', 'signin', 'signup', 'hashtag', 'search', 'discover', 'about'
}

TELEGRAM_PLACEHOLDER_SLUGS = {
    'your', 'example', 'demo', 'test', 'channel', 'group', 'username', 'bot', 'mychannel'
}

REGION_DIALING_PREFIX_MAP = {
    'UA': '+380',
    'US': '+1',
    'CA': '+1',
    'GB': '+44',
    'UK': '+44',
    'PL': '+48',
    'DE': '+49',
    'FR': '+33',
    'ES': '+34',
    'IT': '+39',
    'NL': '+31',
    'BE': '+32',
    'AT': '+43',
    'CH': '+41',
    'SE': '+46',
    'NO': '+47',
    'DK': '+45',
    'FI': '+358',
    'PT': '+351',
    'CZ': '+420',
    'RO': '+40',
    'HU': '+36',
    'SK': '+421',
    'IE': '+353'
}

KNOWN_MARKETPLACE_DOMAINS = {
    'answear.ua', 'answear.com', 'answear.pl', 'kasta.ua', 'modnakasta.ua', 'rozetka.com.ua',
    'comfy.ua', 'intertop.ua', 'epicentrk.ua', 'allo.ua', 'foxtrot.com.ua',
    'prom.ua', 'shafa.ua', 'liki24.com', 'makeup.com.ua', 'eva.ua',
    'allegro.pl', 'zalando.de', 'zalando.fr', 'aboutyou.de', 'otto.de', 'bol.com', 'cdiscount.com', 'fnac.com'
}

KNOWN_DOMAIN_REDIRECT_ALIASES = {
    'modnakasta.ua': 'kasta.ua'
}

MARKETPLACE_TEXT_MARKERS = (
    'більше 500 брендів', 'понад 9 млн товарів', 'мільйони товарів', 'маркетплейс',
    'marketplace', 'multi-brand', 'мультибрендовий', 'сотні брендів', 'тисячі брендів',
    'tausende marken', 'top-marken', 'marktplatz', 'plus de 500 marques', 'multimarque',
    'multimarca', 'ponad 500 marek', 'setki marek'
)

DEFAULT_MANUAL_SEEDS: dict[str, dict] = {
    'rozetka.com.ua': {
        'page_title': 'Інтернет-магазин ROZETKA™: офіційний сайт найпопулярнішого онлайн-гіпермаркету в Україні',
        'meta_description': 'ROZETKA — найбільший онлайн-ритейлер та маркетплейс України. Побутова техніка, електроніка, одяг, товари для дому та бізнесу.',
        'company_category': 'E-commerce / Retail Brand',
        'category_confidence': 'high',
        'marketplace_platform': True,
        'marketplace_platform_pollution_detected': False,
        'best_email': 'partner@rozetka.com.ua',
        'all_emails': 'partner@rozetka.com.ua; service@rozetka.com.ua',
        'best_email_type': 'b2b_partnerships',
        'email_source_url': 'https://rozetka.com.ua/ua/seller/',
        'email_source_type': 'contact_page',
        'email_source_note': 'Verified B2B seller/partnership channel from official Rozetka Seller portal',
        'primary_phone': '+380 44 537 0222',
        'e164_phone': '+380445370222',
        'all_phones': '+380 44 537 0222; +380 44 503 8080',
        'phone_availability': 'public',
        'phone_source_url': 'https://rozetka.com.ua/ua/contacts/',
        'decision_maker_name': 'Владислав Чечоткін',
        'decision_maker_role': 'Co-Founder',
        'decision_maker_source_url': 'https://rozetka.com.ua/ua/about/',
        'decision_maker_source_type': 'about_page',
        'decision_makers_found': 'Владислав Чечоткін (Co-Founder) [https://rozetka.com.ua/ua/about/]',
        'linkedin_url': 'https://www.linkedin.com/company/rozetka',
        'instagram_url': 'https://www.instagram.com/rozetkaua',
        'facebook_url': 'https://www.facebook.com/rozetka.ua',
        'telegram_url': 'https://t.me/rozetka',
        'tiktok_url': 'https://www.tiktok.com/@rozetka',
        'youtube_url': 'https://www.youtube.com/user/rozetka',
        'social_source_url': 'https://rozetka.com.ua/',
        'has_gtm': True,
        'has_ga4': True,
        'has_google_ads': True,
        'has_meta_pixel': True,
        'has_tiktok_pixel': True,
        'has_linkedin_pixel': False,
        'has_pinterest_tag': False,
        'has_hubspot': False,
        'has_klaviyo': False,
        'all_ga4_ids': None,
        'ga4_detection_confidence': 'Manual seed (ID not disclosed)',
        'detected_technologies': 'Google Tag Manager; Google Analytics (GA4); Google Ads Conversion; Meta Pixel; TikTok Pixel',
        'technology_evidence_summary': 'GTM, GA4 (dynamic), Google Ads, Meta Pixel, TikTok Pixel (Manual Audit Seed)',
        'technology_evidence': 'Verified Tier-1 Enterprise Stack (GTM + GA4 + Meta Pixel + Google Ads + TikTok Pixel) via manual_audit seed',
        'verified_at': '2026-10-15T12:00:00Z'
    }
}


def is_valid_gtm_id(candidate: str) -> bool:
    up = candidate.upper()
    if up in GTM_FALSE_POSITIVES:
        return False
    suffix = up[4:]
    if any(ch.isdigit() for ch in suffix):
        return True
    vowels = sum(1 for ch in suffix if ch in 'AEIOUY')
    return len(suffix) in (6, 7) and vowels <= 1


def truncate_error_msg(err: str | None, max_len: int = 80) -> str:
    if not err:
        return ''
    clean = ' '.join(str(err).split())
    if len(clean) <= max_len:
        return clean
    return clean[:max_len - 1].rstrip() + '…'


def sanitize_kv_key(domain: str) -> str:
    return re.sub(r'[^a-zA-Z0-9._-]', '_', domain.lower())


def clean_url_port(url: str | None) -> str | None:
    if not url:
        return None
    cleaned = re.sub(r':(?:443|80)(?=/|$)', '', url)
    parsed = urlparse(cleaned)
    if not parsed.path:
        cleaned = f'{cleaned}/'
    return cleaned


def compute_snapshot_age_days(checked_at_str: str | None) -> int | None:
    if not checked_at_str or not isinstance(checked_at_str, str):
        return None
    try:
        prev_dt = datetime.strptime(checked_at_str, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - prev_dt
        return max(0, delta.days)
    except Exception:
        return None


MULTI_PART_TLDS: set[str] = {
    "com.ua", "in.ua", "org.ua", "net.ua", "lviv.ua", "kyiv.ua", "kiev.ua",
    "dp.ua", "kharkiv.ua", "kharkov.ua", "odesa.ua", "odessa.ua", "pp.ua",
    "co.ua", "biz.ua", "zp.ua", "vn.ua", "poltava.ua", "cv.ua", "if.ua",
    "lutsk.ua", "rv.ua", "sumy.ua", "te.ua", "uz.ua", "zhitomir.ua", "zt.ua",
    "mk.ua", "kr.ua", "ks.ua", "km.ua", "cn.ua", "ck.ua", "co.uk", "org.uk",
    "ac.uk", "gov.uk", "me.uk", "net.uk", "com.de", "co.at", "or.at",
    "com.pl", "net.pl", "org.pl", "waw.pl", "com.br", "com.au", "net.au",
    "org.au", "co.nz", "co.jp", "or.jp", "co.kr", "co.il", "co.za",
    "com.tr", "com.mx", "com.ar", "com.co", "com.sg", "com.hk", "co.in"
}

INFRA_SAN_DENYLIST: tuple[str, ...] = (
    "cloudflare.com", "cloudflaressl.com", "akamaized.net", "akamai.net",
    "akamaihd.net", "fastly.net", "fastlylb.net", "myshopify.com",
    "shopify.com", "amazonaws.com", "cloudfront.net", "azureedge.net",
    "azurewebsites.net", "incapsula.com", "impervadns.net", "sucuri.net",
    "wpengine.com", "kinsta.cloud", "vercel.app", "netlify.app",
    "github.io", "googleusercontent.com", "1e100.net", "letsencrypt.org",
    "digicert.com", "sectigo.com"
)

PARKING_AND_BROKER_DENYLIST: tuple[str, ...] = (
    "dan.com", "sedo.com", "afternic.com", "hugedomains.com", "bodis.com",
    "parkingcrew.net", "above.com", "sav.com", "squadhelp.com", "atom.com",
    "brandbucket.com", "godaddy.com", "namecheap.com", "epik.com", "dynadot.com"
)

TRUSTED_CA_ISSUER_MARKERS: tuple[str, ...] = (
    "digicert", "sectigo", "comodo", "globalsign", "entrust", "godaddy",
    "let's encrypt", "letsencrypt", "internet security research group",
    "google trust services", "amazon", "cloudflare", "microsoft", "apple",
    "certum", "swisssign", "quovadis", "t-systems", "deutsche telekom",
    "harica", "buypass", "actalis", "zerossl", "geotrust", "thawte", "rapidssl"
)

CSP_STRICT_SIGNATURES: dict[str, str] = {
    "googletagmanager.com": "Google Tag Manager",
    "google-analytics.com": "Google Analytics (GA4)",
    "analytics.google.com": "Google Analytics (GA4)",
    "googleadservices.com": "Google Ads Conversion",
    "connect.facebook.net": "Meta Pixel",
    "snap.licdn.com": "LinkedIn Insight Tag",
    "klaviyo.com": "Klaviyo",
    "intercom.io": "Intercom",
    "intercomcdn.com": "Intercom",
    "hs-scripts.com": "HubSpot",
    "hubspot.com": "HubSpot",
    "stripe.com": "Stripe",
    "adyen.com": "Adyen",
    "klarna.com": "Klarna",
    "klarnaservices.com": "Klarna",
    "billie.io": "Billie",
    "mondu.ai": "Mondu",
    "hokodo.co": "Hokodo",
    "two.inc": "Two",
    "mollie.com": "Mollie",
    "braintreegateway.com": "Braintree",
    "checkout.com": "Checkout.com",
    "gorgias.chat": "Gorgias",
    "zendesk.com": "Zendesk",
    "zdassets.com": "Zendesk",
    "dynamicyield.com": "Dynamic Yield",
    "optimizely.com": "Optimizely",
    "visualwebsiteoptimizer.com": "VWO",
    "hotjar.com": "Hotjar",
    "clarity.ms": "Microsoft Clarity",
    "sentry.io": "Sentry",
    "datadoghq.com": "Datadog",
    "nr-data.net": "New Relic",
    "bugsnag.com": "Bugsnag",
    "segment.com": "Segment",
    "segment.io": "Segment",
    "adobedtm.com": "Adobe Analytics",
    "omtrdc.net": "Adobe Analytics",
    "tiqcdn.com": "Tealium",
    "amplitude.com": "Amplitude",
    "mixpanel.com": "Mixpanel",
    "mxpnl.com": "Mixpanel",
    "braze.com": "Braze",
    "algolia.net": "Algolia",
    "algolianet.com": "Algolia",
    "criteo.com": "Criteo",
    "tiktok.com": "TikTok Pixel",
    "snapchat.com": "Snapchat Pixel",
    "pinterest.com": "Pinterest Tag",
    "pinimg.com": "Pinterest Tag",
    "global-e.com": "Global-e",
}

DKIM_ESP_SELECTORS: dict[str, tuple[str, str]] = {
    "kl._domainkey": ("klaviyo.com", "Klaviyo"),
    "hs1._domainkey": ("hubspotemail.net", "HubSpot"),
    "s1._domainkey": ("sendgrid.net", "SendGrid"),
    "k1._domainkey": ("mcsv.net", "Mailchimp"),
    "pm._domainkey": ("postmarkapp.com", "Postmark"),
    "zendesk1._domainkey": ("zendesk.com", "Zendesk"),
}

DNS_TXT_TECH_SIGNATURES: dict[str, str] = {
    "spf.protection.outlook.com": "Microsoft 365",
    "_spf.google.com": "Google Workspace",
    "hubspot-developer-verification": "HubSpot",
    "spf.hubspot.com": "HubSpot",
    "_spf.salesforce.com": "Salesforce",
    "mail.zendesk.com": "Zendesk",
    "klaviyo-site-verification": "Klaviyo",
    "servers.mcsv.net": "Mailchimp",
    "sendgrid.net": "SendGrid",
    "amazonses.com": "Amazon SES",
    "sendpulse.com": "SendPulse",
}

MX_SEG_FIREWALL_SIGNATURES: dict[str, str] = {
    "hornetsecurity.com": "Hornetsecurity",
    "antispameurope.com": "Hornetsecurity",
    "mimecast.com": "Mimecast",
    "pphosted.com": "Proofpoint",
    "ppe-hosted.com": "Proofpoint Essentials",
    "barracudanetworks.com": "Barracuda SEG",
    "iphmx.com": "Cisco IronPort",
    "sophos.com": "Sophos Email Security",
}

ATS_CNAME_SIGNATURES: dict[str, str] = {
    "personio.de": "Personio",
    "personio.com": "Personio",
    "greenhouse.io": "Greenhouse",
    "lever.co": "Lever",
    "ashbyhq.com": "Ashby",
    "workable.com": "Workable",
    "smartrecruiters.com": "SmartRecruiters",
    "teamtailor.com": "Teamtailor",
    "bamboohr.com": "BambooHR",
}

LOGISTICS_AND_RETURNS_SIGNATURES: dict[str, tuple[str, str]] = {
    "novaposhta.ua": ("Nova Poshta", "carrier"),
    "nova-poshta": ("Nova Poshta", "carrier"),
    "inpost.pl": ("InPost", "carrier"),
    "inpost.co.uk": ("InPost", "carrier"),
    "paczkomat": ("InPost", "carrier"),
    "dhl.com": ("DHL", "carrier"),
    "dhl.de": ("DHL", "carrier"),
    "dpd.com": ("DPD", "carrier"),
    "dpd.de": ("DPD", "carrier"),
    "gls-group": ("GLS", "carrier"),
    "myhermes.de": ("Hermes", "carrier"),
    "evri.com": ("Evri", "carrier"),
    "sendcloud.sc": ("Sendcloud", "3pl_orchestrator"),
    "sendcloud.com": ("Sendcloud", "3pl_orchestrator"),
    "shipstation.com": ("ShipStation", "3pl_orchestrator"),
    "shipbob.com": ("ShipBob", "3pl_orchestrator"),
    "loopreturns.com": ("Loop Returns", "returns_portal"),
    "returngo.ai": ("ReturnGO", "returns_portal"),
    "narvar.com": ("Narvar", "returns_portal"),
    "parcellab.com": ("parcelLab", "returns_portal"),
    "aftership.com": ("AfterShip", "returns_portal"),
}

SAFE_DEMO_SCHEDULER_PATTERNS: dict[str, tuple[str, ...]] = {
    "Calendly": ("calendly.com/", "assets.calendly.com"),
    "Chili Piper": ("chilipiper.com/",),
    "HubSpot Meetings": ("meetings.hubspot.com/", "hubspot.com/meetings/"),
    "SavvyCal": ("savvycal.com/",),
    "Cal.com": ("://cal.com/", "://app.cal.com/", ".cal.com/embed", "data-cal-link="),
}

EAA_ACCESSIBILITY_WIDGETS: dict[str, str] = {
    "userway.org": "UserWay",
    "accessibe.com": "accessiBe",
    "audioeye.com": "AudioEye",
    "eye-able.com": "Eye-Able",
    "equalweb.com": "EqualWeb",
}

ENTERPRISE_PIM_ERP_CMS_SIGNATURES: dict[str, tuple[str, ...]] = {
    "Contentful": ("images.ctfassets.net",),
    "Storyblok": ("a.storyblok.com",),
    "Sanity": ("cdn.sanity.io",),
    "Builder.io": ("cdn.builder.io",),
    "Prismic": ("prismic.io",),
    "Akeneo PIM": ("akeneo.com",),
    "Pimcore": ("pimcore",),
    "Salsify PIM": ("salsify.com",),
    "Oracle NetSuite": ("netsuite.com",),
    "Odoo ERP": (".odoo.com", "://odoo.com", "/web/static/src/"),
}

TOXIC_COMPLIANCE_LOCAL_PARTS: set[str] = {
    "datenschutz", "dpo", "privacy", "gdpr", "dsgvo", "dataprotection",
    "widerruf", "revocation", "cancellation", "retoure", "returns",
    "compliance", "legal", "rechtsabteilung", "abuse", "security",
    "copyright", "dmca", "ombudsman", "arbitration", "whistleblower"
}

UA_POPULAR_NAME_ALIASES: dict[str, list[str]] = {
    "oleksandr": ["alexandr", "alexander", "alex", "olexandr"],
    "oleksii": ["alexey", "aleksei", "alex"],
    "yuliia": ["julia", "yulia", "iuliia"],
    "yevhen": ["evgen", "eugene", "yevgen", "evgeniy"],
    "yevhenii": ["evgeniy", "eugene", "evgen"],
    "dmytro": ["dmitry", "dmitriy", "dima"],
    "serhii": ["sergey", "sergii", "sergei"],
    "andrii": ["andrey", "andriy", "andrew"],
    "nataliia": ["natalia", "natalya", "natasha"],
    "kateryna": ["ekaterina", "kate", "katerina"],
    "volodymyr": ["vladimir", "vlad"],
    "mykola": ["nikolay", "nick"],
    "urii": ["yuri", "yuriy", "yurii"],
    "yurii": ["yuri", "yuriy"],
    "tetiana": ["tatiana", "tatyana", "tanya"],
    "victoriia": ["victoria", "viktoriia", "vika"],
    "viktoriia": ["victoria", "viktoria", "vika"],
}
