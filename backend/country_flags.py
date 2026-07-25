import pycountry

COUNTRY_ALIASES = {
    "UK": "GB",
    "USA": "US",
    "Russia": "RU",
    "South Korea": "KR",
    "North Korea": "KP",
    "Vietnam": "VN",
    "Iran": "IR",
    "Syria": "SY",
    "Venezuela": "VE",
    "Bolivia": "BO",
    "Moldova": "MD",
    "Macedonia": "MK",
    "Tanzania": "TZ",
    "Czech Republic": "CZ",
    "UAE": "AE",
    "Taiwan": "TW",
    "Great Britain": "GB",
    "United Kingdom": "GB",
    "United States": "US",
    "United States of America": "US",
    "Russian Federation": "RU",
    "Republic of Korea": "KR",
    "Democratic People's Republic of Korea": "KP",
    "Viet Nam": "VN",
    "Syrian Arab Republic": "SY",
    "Bolivarian Republic of Venezuela": "VE",
    "Plurinational State of Bolivia": "BO",
    "Republic of Moldova": "MD",
    "North Macedonia": "MK",
    "United Republic of Tanzania": "TZ",
    "Czechia": "CZ",
    "United Arab Emirates": "AE",
    "Taiwan, Province of China": "TW",
}

def iso_to_flag(iso_code: str) -> str:
    if not iso_code or len(iso_code) != 2:
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in iso_code.upper())

def get_flag_emoji(country_name: str) -> str:
    if not country_name or country_name == "Unknown":
        return "🏳️"
    
    if country_name in COUNTRY_ALIASES:
        return iso_to_flag(COUNTRY_ALIASES[country_name])
    
    try:
        country = pycountry.countries.lookup(country_name)
        return iso_to_flag(country.alpha_2)
    except (LookupError, AttributeError):
        for c in pycountry.countries:
            names = [c.name.lower()]
            if hasattr(c, "common_name"):
                names.append(c.common_name.lower())
            if hasattr(c, "official_name"):
                names.append(c.official_name.lower())
            if country_name.lower() in names:
                return iso_to_flag(c.alpha_2)
        return "🏳️"
