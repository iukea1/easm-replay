"""Load and validate the permission for a scan (recon-recursion's scope file), and decide what it covers.

BBOT rejects unknown preset keys, so `authorization` is checked here and only the part BBOT understands is
passed on (see `Scope.as_preset`). Every entry is stored in the one spelling that BBOT also uses, so what was
approved is what gets scanned. Entries with two possible readings are refused.
"""

import datetime as dt
import gzip
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from functools import cache, cached_property
from pathlib import Path
from urllib.parse import urlsplit

from . import KitError, limits
from .limits import Limits

INTENSITIES = ("passive", "standard", "full")  # ordered, quietest first
KINDS = ("owned", "supplier")
SCOPE_KEYS = {"description", "kind", "authorization", "targets", "blacklist", "strict_scope", "limits"}
AUTH_KEYS = {"granted_by", "reference", "expires", "max_intensity"}
HOST = re.compile(r"(?!-)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+", re.I)
WIDEST_NETWORK = {4: 16, 6: 48}
MOST_ENTRIES, LONGEST_TEXT = 5000, 1000
# A name the way BBOT writes it: no label starts or ends with a hyphen, and the last one has no underscore.
_NAME = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)*(?:xn--)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")

_LETTERS = {"Ll", "Lu", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd"}

# Addresses that are nobody's public address. A scan of them would reach our own network, not the customer's.
# The example networks (192.0.2.0/24 and so on) are allowed: they lead nowhere, and the demo uses them.
FORBIDDEN = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
        "168.63.129.16/32",  # Azure answers here from inside every virtual machine
        # Everything but 2000::/3. That includes loopback, private, link-local and written-out IPv4 addresses.
        "::/3", "4000::/2", "8000::/1",
        "2001::/23", "2002::/16",  # tunnels: an IPv4 address is hidden inside
    )
]  # fmt: skip
# Names that only an internal resolver answers.
INTERNAL = set("localhost localdomain local internal intranet lan home corp private arpa onion alt".split())

# The Public Suffix List as https://publicsuffix.org/list/public_suffix_list.dat serves it, unchanged and gzipped.
# It is under the Mozilla Public License 2.0, not under this project's licence. Its header names version and commit.
SUFFIXES = Path(__file__).with_name("public_suffixes.txt.gz")

# The lists from here on are our own. They add to the Public Suffix List and take nothing away from it.
# Endings under which strangers register names. Those of two letters also count with GENERIC in front ("com.au").
GENERIC = set("com net org edu gov mil co ac gob gouv".split())
_ENDINGS = """
    ae: sch
    ag: nom
    ai: off
    am: commune
    ao: ed gv it og pb
    ar: bet coop int musica mutual senasa tur
    at: gv or
    au: asn id conf oz act nsw nt qld sa tas vic wa
    az: biz info int name pp pro
    bb: biz info store tv
    bi: or
    bj: africa agro architectes assur avocats eco econo info loisirs money ote restaurant resto tourism univ
    bo: int tv web
    br: abc adm adv agr aju am app arq art ato bet bhz bib bio blog bmd bsb cim cng cnt coop coz cri def des det
      dev ecn eco emp enf eng esp etc eti far flog fm fnd fot foz fst g12 geo ggf gru imb ind inf jab jdf jor
      jus leg lel log mat med mp mus not ntr odo ong poa ppg pro psc psi pvh qsl rec rep rio seg sjc slg slz srv
      taxi tc tec teo the tmp trd tur tv udi vet vix vlog wiki zlg
    by: of
    ca: ab bc mb nb nf nl ns nt nu on pe qc sk yk gc
    ci: asso ed go int or
    cn: ah bj cq fj gd gs gx gz ha hb he hi hk hl hn jl js jx ln mo nm nx qh sc sd sh sn sx tj tw xj xz yn zj
    co: nom
    cr: ed fi go or sa
    cu: inf nat
    cv: id int nome publ
    cy: biz ekloges ltd press pro tm
    do: art sld web
    dz: art asso pol soc tm
    ec: fin info k12 med pro
    ee: aip fie lib med pri riik
    eg: eun info me name sci sport tv
    es: nom
    et: biz info name
    fi: aland
    fj: biz info name pro
    fr: asso nom prd tm avoues cci greta huissier-justice
    ge: pvt school
    gi: ltd mod
    gp: asso mobi
    gt: ind
    gu: guam info web
    hk: idv
    hr: from iz name
    ht: adult art asso coop firm info med perso pol pro rel shop
    hu: info priv
    id: biz desa go my or ponpes sch web
    il: idf k12 muni
    im: tt tv
    in: 5g 6g ai am bihar biz business ca cn coop cs delhi dr er firm gen gujarat ind info int internet io me
      nic pg post pro res travel tv uk up us
    int: eu
    io: nom
    ir: id sch
    jo: agri ai eng fm per phd sch tv
    jp: ad ed go gr lg ne or
    ke: go info me mobi ne or sc
    ki: biz info
    km: ass nom prd tm asso coop medecin notaires pharmaciens presse veterinaire
    kp: rep tra
    kr: ai es go hs io it kg me ms ne or pe re sc busan chungbuk chungnam daegu daejeon gangwon gwangju
      gyeongbuk gyeonggi gyeongnam incheon jeju jeonbuk jeonnam seoul ulsan
    kw: emb ind
    la: info int per
    lk: assn grp hotel int ltd ngo sch soc web
    ls: biz info sc
    lv: asn conf id
    ly: id med plc sch
    ma: press
    mc: asso tm
    me: its priv
    mg: nom prd
    mk: inf name
    ml: art asso info inst pr presse
    mu: or
    mv: aero biz coop info int museum name pro
    mw: biz coop int
    my: biz name
    mz: adv
    na: alt
    nc: asso nom
    nf: arts firm info other per rec store web
    ng: mobi name sch
    ni: biz in info int nom web
    nr: biz info
    nz: cri geek gen govt health iwi kiwi maori parliament school
    om: med museum pro
    pa: abo ing med nom sld
    pe: nom
    ph: ngo
    pk: biz fam gkp gog gok gop gos web
    pl: info biz waw warszawa krakow poznan wroc
    pr: biz info isla name pro est prof
    pro: aaa aca acct avocat bar cpa eng jur law med recht
    ps: plo sec
    pt: int nome publ
    py: coop
    qa: name sch
    re: asso
    ro: arts firm info nom nt rec store tm www
    rs: in
    rw: coop
    sa: med pub sch
    sd: info med tv
    se: bd brand fh fhsk fhv komforb kommunalforbund komvux lanbib naturbruksgymn parti pp press tm
    sn: art perso univ
    so: me
    ss: biz me sch
    st: consulado embaixada principe saotome store
    sv: red
    th: go in mi or
    tj: biz go int name nic test web
    tm: nom
    tn: ens fin ind info intl mincom nat perso tourism
    tr: av bbs bel biz dr gen info k12 kep name pol tel tsk tv web nc
    tt: biz info name pro
    tw: club ebiz game idv
    tz: go hotel info me mobi ne or sc tv
    ua: in kiev kyiv kharkov lviv odessa dnipro
    ug: go ne or sc us
    uk: ltd me nhs plc police
    us: ak al ar az ca ct dc de fl ga hi ia id il in ks ky la ma md me mi mn mo ms mt nc nd ne nh nj nm nv ny oh
      ok or pa ri sc sd tn tx ut va vt wa wi wv wy dni fed isa kids nsn
    uy: gub
    ve: arts bib e12 emprende firm info int nom rar rec store tec web
    vi: k12
    vn: biz info name pro health int id io ai
    za: agric alt grondar law ngo nic nis nom school tm web
    zm: biz info sch
"""
# Every name directly below these is an ending of its own.
_ANY_BELOW = set("bd ck er fk jm kh mm np pg nom.br kawasaki.jp kitakyushu.jp kobe.jp nagoya.jp sapporo.jp sendai.jp"
                 " yokohama.jp sch.uk".split())  # fmt: skip
_BUT = {"www.ck"} | {f"city.{c}.jp" for c in "kawasaki kitakyushu kobe nagoya sapporo sendai yokohama".split()}
# Services where every customer gets a name below the provider's domain. Strangers share these, so controlling the
# parent proves nothing: each customer has to prove their own name below it.
# Names with a "*." rule in the Public Suffix List are left to it (run.app): there the customer is one level deeper.
PLATFORMS = set("""
    github.io githubusercontent.com app.github.dev gitlab.io bitbucket.io blogspot.com wordpress.com herokuapp.com
    herokussl.com herokudns.com netlify.app netlify.com vercel.app vercel.dev now.sh pages.dev workers.dev web.app
    cloudflarestorage.com r2.cloudflarestorage.com r2.dev trycloudflare.com firebaseapp.com firebaseio.com appspot.com
    cloudfunctions.net googleusercontent.com withgoogle.com amazonaws.com amazonaws.com.cn cloudfront.net
    elasticbeanstalk.com amplifyapp.com amazoncognito.com awsglobalaccelerator.com on.aws
    azurewebsites.net scm.azurewebsites.net azurestaticapps.net azurecontainerapps.io azurecr.io
    azureedge.net azurefd.net z01.azurefd.net azure-api.net azure-mobile.net azure-devices.net azure.com cloudapp.net
    vault.azure.net azure.net windows.net trafficmanager.net onmicrosoft.com powerappsportals.com sharepoint.com
    myshopify.com shopifypreview.com wixsite.com wixstudio.com wixstudio.io wix.run weebly.com squarespace.com
    webflow.io framer.app framer.website carrd.co jimdosite.com webnode.page strikingly.com ghost.io substack.com
    tumblr.com altervista.org 000webhostapp.com hostingersite.com wpengine.com wpenginepowered.com pantheonsite.io
    kinsta.app kinsta.cloud kinsta.page plesk.page pythonanywhere.com notion.site gitbook.io readme.io
    fly.dev onrender.com render.com surge.sh railway.app up.railway.app koyeb.app deno.dev deno.net glitch.me
    replit.app repl.co csb.app stackblitz.io webcontainer.io gitpod.io lovable.app hf.space streamlit.app
    gradio.live supabase.co readthedocs.io readthedocs-hosted.com ondigitalocean.app
    backblazeb2.com b-cdn.net scw.cloud cleverapps.io scalingo.io appdomain.cloud mybluemix.net
    ondemand.com oraclecloud.com fastly.net fastlylb.net akamaized.net edgekey.net edgesuite.net akamaiedge.net
    zendesk.com freshdesk.com atlassian.net statuspage.io salesforce.com force.com my.site.com service-now.com okta.com
    auth0.com
    eu.org pp.ua is-a.dev js.org thedev.id co.com uk.com us.com de.com eu.com gb.net uk.net br.com cn.com jpn.com za.com
    ru.com sa.com se.net com.de com.se in.net
""".split())  # fmt: skip
# Free names, dynamic DNS and tunnels. Here a stranger can often set any record, also a TXT record at the top.
PLATFORMS |= set("""
    afraid.org mooo.com chickenkiller.com crabdance.com ignorelist.com jumpingcrab.com strangled.net twilightparadox.com
    us.to uk.to my.to privatedns.org allowed.org biz.tm info.tm home.kg punked.us soon.it
    duckdns.org dyndns.org dyndns.info dyndns.biz dyndns.tv dyndns.ws dnsalias.com dnsalias.net dnsalias.org homeip.net
    homedns.org homelinux.com homelinux.net homelinux.org is-a-geek.com gotdns.com gotdns.org gotdns.ch
    ddns.net no-ip.org no-ip.com no-ip.biz no-ip.info no-ip.ca no-ip.co.uk noip.me noip.us hopto.org hopto.me zapto.org
    sytes.net myftp.org myftp.biz myvnc.com myddns.me ddnsking.com redirectme.net bounceme.net onthewifi.com viewdns.net
    webhop.me 3utilities.com serveftp.com servebeer.com serveblog.net servecounterstrike.com servegame.com
    servehalflife.com servehttp.com serveirc.com serveminecraft.net servemp3.com servepics.com servequake.com
    freedynamicdns.net freedynamicdns.org
    dynu.com dynu.net dynuddns.com dynuddns.net freeddns.org ddnsfree.com ddnsgeek.com giize.com gleeze.com kozow.com
    loseyourip.com ooguy.com theworkpc.com casacam.net accesscam.org camdvr.org mywire.org webredirect.org
    dynv6.net v6.rocks v6.army dns.army dns.navy dedyn.io desec.io changeip.com dynamic-dns.net spdns.de spdns.eu
    spdns.org ddnss.de ddnss.org selfhost.de selfhost.eu myfritz.net goip.de cloudns.net cloudns.cc cloudns.cl
    cloudns.org
    synology.me myds.me diskstation.me dscloud.me i234.me myqnapcloud.com asuscomm.com tplinkdns.com
    sslip.io nip.io xip.io traefik.me localtest.me lvh.me
    ngrok.io ngrok.app ngrok.dev ngrok-free.app ngrok-free.dev loca.lt lhr.life localhost.run serveo.net ts.net
""".split())  # fmt: skip
# Below some of them, a service or region stands between the provider and the customer's own name.
_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d"
_BETWEEN = re.compile(rf"""
    (?:(?:{_REGION}|s3(?:-(?:website|accesspoint|fips|control|outposts|object-lambda))?(?:-{_REGION})?|elb
        |compute(?:-1)?|rds|execute-api|lambda-url|cache|es|aoss|redshift|vpce|dualstack|auth)\.)+
      (?:amazonaws\.com(?:\.cn)?|on\.aws|elasticbeanstalk\.com|awsapprunner\.com|amazoncognito\.com)
    |(?:[a-z0-9]+\.)?cloudapp\.azure\.com|[a-z]+\d?-\d\d\.azurewebsites\.net|\d+\.azurestaticapps\.net
    |[a-z0-9]+\.(?:azurecontainerapps|azurecontainer)\.io
    |(?:(?:(?:z\d+\.)?web|blob|file|queue|table|dfs)\.)?core\.windows\.net
    |(?:database|servicebus|search|cache|redis\.cache|privatelink\.[a-z.]+)\.windows\.net
    |(?:[a-z]+-[a-z]+\d+|a)\.run\.app|(?:[a-z]+\.)?r\.appspot\.com
    |(?:[a-z]{{3}}\d|cdn|[a-z]{{3}}\d\.cdn)\.digitaloceanspaces\.com|[a-z]{{2}}-[a-z]+-\d\.linodeobjects\.com
    """, re.X)  # fmt: skip


def _endings():
    found, top = set(), ""
    for word in _ENDINGS.split():
        if word.endswith(":"):
            top = word[:-1]
        else:
            found.add(f"{word}.{top}")
    return found


ENDINGS = _endings()


@cache
def _suffixes():
    """{platforms: (endings, names with an ending of its own for everything below, exceptions)}, read once.

    True has the whole list. False leaves out its private section, which are the platforms.
    Without the file this fails, and so does every permission: guessing would let strangers prove shared names.
    """
    registries, everything = (set(), set(), set()), (set(), set(), set())
    private = False
    for line in gzip.decompress(SUFFIXES.read_bytes()).decode().splitlines():
        if line.startswith("//"):
            private = private or "===BEGIN PRIVATE DOMAINS===" in line
            continue
        rule = line.split(maxsplit=1)[0] if line.strip() else ""
        kind = 2 if rule.startswith("!") else 1 if rule.startswith("*.") else 0
        if name := _spell(rule.removeprefix("!").removeprefix("*.")):
            for lists in (everything,) if private else (registries, everything):
                lists[kind].add(name)
    if not private or len(registries[0]) < 1000:
        raise ValueError(f"{SUFFIXES.name} is damaged")
    return {True: everything, False: registries}


def _is_ending(name, platforms):
    """Can strangers register names directly below this one?"""
    first, _, rest = name.partition(".")
    if not rest:
        return True  # also an unknown one: the list's own rule for those is "*"
    exact, any_below, exceptions = _suffixes()[platforms]
    if name in _BUT or name in exceptions:
        return False
    # The list doesn't count the parent of a "*." rule as an ending. Strangers share that name too, so we do.
    if name in exact or name in any_below or rest in any_below:
        return True
    if name in ENDINGS or name in _ANY_BELOW or rest in _ANY_BELOW:
        return True
    if platforms and (name in PLATFORMS or _BETWEEN.fullmatch(name)):
        return True
    return first in GENERIC and len(rest) == 2


def registrable(host, platforms=True):
    """"example.co.uk" for "www.example.co.uk", or "" for an ending such as co.uk or github.io, or an address.

    The endings come from the Public Suffix List and from our own lists above. A missing one makes an ending look
    like a domain. That is harmless for registries: scanning needs a DNS record at `_easm-challenge` below it, and
    registries sell no names with an underscore. Free DNS services do hand them out, so PLATFORMS adds more of them.
    With `platforms=False`, "github.io" itself is the domain of everything below it.
    """
    host = _spell(str(host or "").strip().removesuffix(".").removeprefix("*."))
    if not host or not HOST.fullmatch(host) or _is_number(host.rpartition(".")[2]):
        return ""
    labels = host.split(".")
    for start in range(len(labels)):  # the longest ending counts
        if _is_ending(".".join(labels[start:]), bool(platforms)):
            return ".".join(labels[start - 1 :]) if start else ""
    return ""


def _is_number(label):
    """127.1, 0177.0.0.1 and 0x7f.1 are addresses to many programs."""
    return label.isdigit() or bool(re.fullmatch(r"0x[0-9a-f]*", label))


def _spell(name):
    """The name in lower case and punycode, like BBOT and DNS write it. "" if it isn't one."""
    if len(name) > 253:  # before the slow part below
        return ""
    name = re.sub("[。．｡]", ".", name).lower()
    if not name.isascii():
        # Letters, their accents and digits, but no "①" or "½", which would turn into other characters.
        if any(unicodedata.category(c) not in _LETTERS and c not in ".-_" for c in name):
            return ""
        labels = []
        for label in unicodedata.normalize("NFKC", name).lower().split("."):
            if not label.isascii():
                label = f"xn--{label.encode('punycode').decode()}"
            labels.append(label)
        name = ".".join(labels)
    return name if len(name) <= 253 and _NAME.fullmatch(name) else ""


def is_public(address):
    """False for every address that a scan must never reach, also when IPv6 hides an IPv4 address."""
    address = ipaddress.ip_address(address)
    return not any(address in net for net in FORBIDDEN if net.version == address.version)


# What a permission covers


def _network(text):
    try:
        return ipaddress.ip_network(text, strict=False)
    except (ValueError, TypeError):
        return None


class Border:
    """Which hosts a permission covers. The pure equivalent of BBOT's BBOTTarget, for host names, addresses and ranges.

    BBOT also reads URLs, mail addresses and host:port. Here those are not in scope, so pass the host alone.
    """

    def __init__(self, targets, blacklist=(), strict=False):
        self.strict = strict
        self._targets, self._blacklist = _index(targets), _index(blacklist)

    def covering(self, host):
        """The target that covers the host, or "". Says nothing about the blacklist."""
        return _find(self._targets, host, self.strict)

    def blacklisted(self, host):
        host = str(host).strip().rstrip(".。")  # a careless spelling is no way around it
        if _find(self._blacklist, host, False):
            return True
        inner = getattr(getattr(_network(host), "network_address", None), "ipv4_mapped", None)
        return bool(inner and _find(self._blacklist, str(inner), False))  # BBOT misses these

    def in_scope(self, host):
        return bool(self.covering(host)) and not self.blacklisted(host)


def _index(entries):
    """({name: entry}, {(version, prefix length): {network address: entry}})"""
    names, networks = {}, {}
    for entry in entries:
        net = _network(entry)
        if net:
            networks.setdefault((net.version, net.prefixlen), {})[int(net.network_address)] = entry
        elif name := _spell(entry.removesuffix(".")):
            names[name] = entry
    return names, networks


def _find(index, host, strict):
    names, networks = index
    host = str(host)
    net = _network(host)
    if net:
        if getattr(net.network_address, "scope_id", None):
            return ""
        fits = []
        for (version, length), known in networks.items():
            if version == net.version and length <= net.prefixlen:
                shift = net.max_prefixlen - length
                if entry := known.get(int(net.network_address) >> shift << shift):
                    fits.append((length, entry))
        # BBOT names the widest entry, and in strict mode the narrowest.
        return (max(fits) if strict else min(fits))[1] if fits else ""
    name = _spell(host)
    if not name or strict:
        return names.get(name, "")
    labels = name.split(".")
    return next((names[n] for i in range(len(labels), 0, -1) if (n := ".".join(labels[i - 1 :])) in names), "")


def in_scope(scope, host):
    return scope.border.in_scope(host)


@dataclass
class Scope:
    name: str
    granted_by: str
    expires: dt.date
    targets: list
    reference: str = ""
    max_intensity: str = "standard"
    blacklist: list = field(default_factory=list)
    strict: bool = False
    kind: str = "owned"  # a supplier's systems are not ours to test, so only passive scans
    limits: Limits | None = None
    description: str = ""
    # What people said is not theirs, [{host, keeps}]. No part of the permission: it only takes away, see gate.without.
    excluded: list = field(default_factory=list)

    @cached_property
    def border(self):
        return Border(self.targets, self.blacklist, self.strict)

    @property
    def off_limits(self):
        """Everything to stay away from, as entries for BBOT's blacklist."""
        return [*self.blacklist, *(_all_but(row["host"], row["keeps"]) for row in self.excluded)]

    def expired(self, today=None):
        return (today or dt.datetime.now(dt.timezone.utc).date()) > self.expires

    def as_preset(self):
        """The subset of the permission that BBOT itself enforces."""
        pace = self.limits.config() if self.limits else {}
        preset = {"targets": self.targets, "config": {"scope": {"strict": self.strict}, **pace}}
        if self.off_limits:
            preset["blacklist"] = self.off_limits
        return preset


def _all_but(host, keeps):
    """An entry for BBOT's blacklist: the host and all below it, but not `keeps` and what is below those.

    A plain entry always takes everything below it, so with `keeps` it is a pattern. BBOT searches that in host names
    and in whole URLs. It also cuts its lists at commas and spaces, so a pattern can't have any.
    """
    if not keeps:
        return host
    below, end = r"(?:[a-z0-9_-]+\.)*", r"(?::\d+)?(?:[/?#]|$)"
    kept = "|".join(map(re.escape, keeps))
    start = r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^/?#@]*@)?"
    return f"REGEX:{start}(?!{below}(?:{kept}){end}){below}{re.escape(host)}{end}"


# Reading one


def _string_list(data, key, where):
    value = data.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise KitError(f"{where}: '{key}' must be a list of strings")
    if len(value) > MOST_ENTRIES:
        raise KitError(f"{where}: '{key}' can have at most {MOST_ENTRIES} entries")
    return value


def _text(value, key, where):
    value = str(value or "")
    if len(value) > LONGEST_TEXT or "\0" in value:
        raise KitError(f"{where}: '{key}' is too long, at most {LONGEST_TEXT} characters")
    return value


def _shown(entry):
    return "".join(c if c.isprintable() else "?" for c in entry)[:100]


def _entry(entry, what, where):
    """One target or blacklist entry as a network or as a name in BBOT's spelling."""
    text, shown = entry.strip(), _shown(entry)
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        net = None
    if net:
        if "%" in text:
            raise KitError(f"{where}: {what} '{shown}' belongs to one network card. Leave out the part after %")
        if getattr(net.network_address, "ipv4_mapped", None):
            raise KitError(f"{where}: write {what} '{shown}' as an IPv4 address")
        return net, str(net) if net.num_addresses > 1 else str(net.network_address)
    # Two standards read these letters differently, so "straße.de" could mean two domains.
    small = unicodedata.normalize("NFKC", text[:MOST_ENTRIES]).lower()
    if small != small.casefold() or set(small) & set("\u200c\u200d"):
        raise KitError(f"{where}: write {what} '{shown}' in its xn-- form, so that it can't be mistaken")
    return None, _spell(text.removesuffix("."))


def _check_target(entry, where, lab):
    net, name = _entry(entry, "target", where)
    shown = _shown(entry)
    if net:
        if net.prefixlen < WIDEST_NETWORK[net.version]:
            raise KitError(f"{where}: target '{shown}' is wider than /{WIDEST_NETWORK[net.version]}; split it up")
        if not lab and any(net.overlaps(bad) for bad in FORBIDDEN if bad.version == net.version):
            raise KitError(f"{where}: target '{shown}' is or contains a private or reserved address")
        return name
    if not HOST.fullmatch(name) or _is_number(name.rpartition(".")[2]):
        raise KitError(f"{where}: target '{shown}' is not a domain name, IP address or CIDR range")
    if not lab:
        if name.rpartition(".")[2] in INTERNAL:
            raise KitError(f"{where}: target '{shown}' is a name for internal networks")
        if not registrable(name):
            raise KitError(f"{where}: under '{shown}' anybody can register a name. Enter your own domain")
    return name


def _check_blacklist(entry, where):
    """Any host, of any size: it only takes away. Of a URL or host:port, BBOT blocks the whole host, so say that."""
    text = entry.strip()
    if "://" in text or re.fullmatch(r"[^:/@]+:\d{1,5}|\[[0-9a-f:.]+\]:\d{1,5}", text, re.I):
        try:
            text = urlsplit(text if "://" in text else f"//{text}").hostname or ""
        except ValueError:
            text = ""
    _, name = _entry(text, "blacklist entry", where)
    if not name:
        raise KitError(
            f"{where}: blacklist entry '{_shown(entry)}' is not a domain name, IP address or CIDR range"
            " (subdomains are always included)"
        )
    return name


def _date(value):
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\d", value, re.A):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            return None
    return value if type(value) is dt.date else None


def parse(name, data, where="permission", lab=False):
    """Turn a permission into a Scope, or raise KitError. Only tests set `lab`: it allows private addresses."""
    if not isinstance(data, dict):
        raise KitError(f"{where}: expected a mapping")
    auth = data.get("authorization")
    if not isinstance(auth, dict):
        raise KitError(f"{where}: missing 'authorization' section (who allowed this scan, and until when)")
    for unknown in sorted(map(str, (set(data) - SCOPE_KEYS) | (set(auth) - AUTH_KEYS))):
        raise KitError(f"{where}: unknown key '{_shown(unknown)}'")

    granted_by = auth.get("granted_by")
    if not isinstance(granted_by, str) or not granted_by.strip():
        raise KitError(f"{where}: authorization.granted_by must name who gave permission")
    expires = _date(auth.get("expires"))
    if not expires:
        raise KitError(f"{where}: authorization.expires must be a date such as 2027-03-31")
    kind = data.get("kind", "owned")
    if kind not in KINDS:
        raise KitError(f"{where}: kind must be one of {', '.join(KINDS)}")
    intensity = auth.get("max_intensity", "passive" if kind == "supplier" else "standard")
    if intensity not in INTENSITIES:
        raise KitError(f"{where}: authorization.max_intensity must be one of {', '.join(INTENSITIES)}")
    if kind == "supplier" and intensity != "passive":
        raise KitError(
            f"{where}: a supplier may only be watched passively. Set authorization.max_intensity to passive."
        )
    strict = data.get("strict_scope", False)
    if not isinstance(strict, bool):
        raise KitError(f"{where}: strict_scope must be true or false")

    targets = _string_list(data, "targets", where)
    if not targets:
        raise KitError(f"{where}: 'targets' is empty")
    blacklist = _string_list(data, "blacklist", where)

    return Scope(
        name=name,
        granted_by=_text(granted_by, "authorization.granted_by", where),
        reference=_text(auth.get("reference"), "authorization.reference", where),
        expires=expires,
        max_intensity=intensity,
        targets=list(dict.fromkeys(_check_target(entry, where, lab) for entry in targets)),
        blacklist=list(dict.fromkeys(_check_blacklist(entry, where) for entry in blacklist)),
        strict=strict,
        kind=kind,
        limits=limits.parse(data.get("limits"), where),
        description=_text(data.get("description"), "description", where),
    )
