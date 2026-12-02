// =========================================================================
// 1. GLOBAL STATE & INITIALIZATION
// =========================================================================
let activeTab = 'radar';
let masterCveData = [];
let newsData = [];
let metadata = {};
let cweMap = {};
let configuredNewsSources = [];
let selectedNewsSource = 'All';
let selectedNewsVendors = new Set();

// Filter States
let radarState = {
  sort: 'newest', // newest, severity, epss, priority
  severities: new Set(),
  vendors: new Set(),
  hasPoc: false,
  hasNuclei: false
};

let vendorState = {
  sort: 'newest', // newest, severity, epss, priority
  severities: new Set(),
  vendors: new Set()
};

let briefFilterState = {
  timeRange: 30, // 1 | 7 | 30 | 'all'
  severities: new Set(),
  vendors: new Set()
};

// Auto-close any open multi-advisory dropdown when clicking outside
document.addEventListener('click', (e) => {
  document.querySelectorAll('details.advisory-dropdown[open]').forEach(el => {
    if (!el.contains(e.target)) el.removeAttribute('open');
  });
});

async function fetchJsonFile(possiblePaths) {
  for (const p of possiblePaths) {
    try {
      const res = await fetch(p, { cache: 'no-store' });
      if (res.ok) return await res.json();
    } catch (_) {}
  }
  return null;
}

// 100-Point Composite Threat Priority Score
function computeThreatPriorityScore(item) {
  const isKev = item.is_kev ? 35 : 0;
  const hasPoc = item.has_poc ? 20 : 0;
  const hasNuclei = item.has_nuclei ? 15 : 0;
  const epssVal = Math.min(1, Math.max(0, parseFloat(item.epss) || 0));
  const epssPts = epssVal * 15;
  const cvssVal = Math.min(10, Math.max(0, parseFloat(item.cvss) || 0));
  const cvssPts = (cvssVal / 10) * 15;
  return isKev + hasPoc + hasNuclei + epssPts + cvssPts;
}

// Standardize any date string to IST display
function formatToIstDate(dateStr, includeTime = false) {
  if (!dateStr || dateStr === '-') return '-';
  const s = String(dateStr).trim();
  if (s.endsWith('IST')) return s;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    const [y, m, d] = s.split('-').map(Number);
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    return `${String(d).padStart(2, '0')} ${months[m - 1] || ''} ${y} (IST)`;
  }
  const parsed = new Date(s);
  if (isNaN(parsed.getTime())) return s;
  if (includeTime) {
    return parsed.toLocaleString('en-IN', {
      timeZone: 'Asia/Kolkata',
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: true
    }) + ' IST';
  }
  return parsed.toLocaleDateString('en-IN', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit',
    month: 'short',
    year: 'numeric'
  }) + ' (IST)';
}

// Strip raw HTML tags & escape safely so Read More never breaks DOM
function stripAndEscapeHtml(raw) {
  if (!raw) return '';
  const tmp = document.createElement('div');
  tmp.innerHTML = String(raw);
  const plain = (tmp.textContent || tmp.innerText || '').replace(/\s+/g, ' ').trim();
  return plain
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// High-visibility Filter Pill Visual State (Works in BOTH Dark and Light mode)
function setFilterPillVisual(btn, isActive, category = 'default') {
  if (!btn) return;
  const base = 'px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer ';
  const inactive = 'border border-slate-300/60 dark:border-slate-700/70 bg-white/50 dark:bg-slate-800/50 text-slate-600 dark:text-slate-300 hover:border-indigo-500/50';

  if (!isActive) {
    btn.className = base + inactive;
    return;
  }

  let activeColor = 'bg-indigo-600 dark:bg-indigo-600 text-white dark:text-white border border-indigo-400 shadow-md shadow-indigo-500/30 ring-2 ring-indigo-400/40';
  if (category === 'Critical') {
    activeColor = 'bg-rose-600 dark:bg-rose-600 text-white dark:text-white border border-rose-400 shadow-md shadow-rose-500/30 ring-2 ring-rose-400/40';
  } else if (category === 'High') {
    activeColor = 'bg-orange-600 dark:bg-orange-600 text-white dark:text-white border border-orange-400 shadow-md shadow-orange-500/30 ring-2 ring-orange-400/40';
  } else if (category === 'Medium') {
    activeColor = 'bg-amber-500 dark:bg-amber-500 text-white dark:text-white border border-amber-300 shadow-md shadow-amber-500/30 ring-2 ring-amber-400/40';
  } else if (category === 'Low') {
    activeColor = 'bg-slate-600 dark:bg-slate-600 text-white dark:text-white border border-slate-400 shadow-md shadow-slate-500/30 ring-2 ring-slate-400/40';
  } else if (category === 'poc') {
    activeColor = 'bg-emerald-600 dark:bg-emerald-600 text-white dark:text-white border border-emerald-400 shadow-md shadow-emerald-500/30 ring-2 ring-emerald-400/40';
  } else if (category === 'nuclei') {
    activeColor = 'bg-sky-600 dark:bg-sky-600 text-white dark:text-white border border-sky-400 shadow-md shadow-sky-500/30 ring-2 ring-sky-400/40';
  }

  btn.className = base + activeColor;
}

async function initDashboard() {
  initTheme();

  const [master, news, meta, cfgFeeds, cwes] = await Promise.all([
    fetchJsonFile(['data/cve_master.json', './data/cve_master.json', '../docs/data/cve_master.json']),
    fetchJsonFile(['data/news.json', './data/news.json', '../docs/data/news.json']),
    fetchJsonFile(['data/sync_meta.json', './data/sync_meta.json', '../docs/data/sync_meta.json']),
    fetchJsonFile(['data/config_feeds.json', './data/config_feeds.json', '../config/feeds.json']),
    fetchJsonFile(['data/cwe_definitions.json', './data/cwe_definitions.json', '../data/cwe_definitions.json'])
  ]);

  if (cwes) cweMap = cwes;

  if (master) {
    masterCveData = master;
    masterCveData.forEach(item => {
      item.priorityScore = computeThreatPriorityScore(item);
      item.severityStr = getCvssSeverity(item.cvss);
    });
  }

  if (news) {
    newsData = news;
    const fromNews = newsData.map(n => n.source).filter(Boolean);
    const fromCfg = Array.isArray(cfgFeeds) ? cfgFeeds.map(f => f.name).filter(Boolean) : [];
    configuredNewsSources = [...new Set([...fromCfg, ...fromNews])];
  }

  if (meta) {
    metadata = meta;
    const syncEl = document.getElementById('meta-sync-time');
    if (syncEl) syncEl.textContent = meta.last_sync || 'Unavailable';
  }

  updateRadarFilters();
  updateVendorFilters();
  renderNewsSourcePills();
  renderNewsView();
}

// =========================================================================
// 2. FILTERING & SORTING LOGIC (RADAR & VENDOR)
// =========================================================================
function sortCveArray(arr, sortMode) {
  return arr.sort((a, b) => {
    if (sortMode === 'severity') {
      const diff = (parseFloat(b.cvss) || -1) - (parseFloat(a.cvss) || -1);
      if (diff !== 0) return diff;
    } else if (sortMode === 'epss') {
      const diff = (parseFloat(b.epss) || -1) - (parseFloat(a.epss) || -1);
      if (diff !== 0) return diff;
    } else if (sortMode === 'priority') {
      const diff = (b.priorityScore || 0) - (a.priorityScore || 0);
      if (diff !== 0) return diff;
    }
    return (b.date_added || '').localeCompare(a.date_added || '');
  });
}

function toggleRadarFilter(type, value) {
  let btn = null;
  let isActive = false;

  if (type === 'severity') {
    btn = document.getElementById(`btn-radar-sev-${value.toLowerCase()}`);
    if (radarState.severities.has(value)) radarState.severities.delete(value);
    else radarState.severities.add(value);
    isActive = radarState.severities.has(value);
    setFilterPillVisual(btn, isActive, value);
  } else if (type === 'vendor') {
    const safeId = value.toLowerCase().replace(/\s+/g, '');
    btn = document.getElementById(`btn-radar-vendor-${safeId}`);
    if (radarState.vendors.has(value)) radarState.vendors.delete(value);
    else radarState.vendors.add(value);
    isActive = radarState.vendors.has(value);
    setFilterPillVisual(btn, isActive, 'default');
  } else if (type === 'flag') {
    btn = document.getElementById(`btn-radar-${value}`);
    if (value === 'poc') {
      radarState.hasPoc = !radarState.hasPoc;
      isActive = radarState.hasPoc;
    }
    if (value === 'nuclei') {
      radarState.hasNuclei = !radarState.hasNuclei;
      isActive = radarState.hasNuclei;
    }
    setFilterPillVisual(btn, isActive, value);
  }

  updateRadarFilters();
}

function clearRadarFilters() {
  radarState.severities.clear();
  radarState.vendors.clear();
  radarState.hasPoc = false;
  radarState.hasNuclei = false;
  radarState.sort = 'newest';

  const sortEl = document.getElementById('radar-sort');
  if (sortEl) sortEl.value = 'newest';

  document.querySelectorAll('[id^="btn-radar-"]').forEach(btn => setFilterPillVisual(btn, false));
  updateRadarFilters();
}

function updateRadarFilters() {
  const sortEl = document.getElementById('radar-sort');
  if (sortEl) radarState.sort = sortEl.value;

  const matchesActiveFilters = (item) => {
    if (radarState.severities.size > 0 && !radarState.severities.has(item.severityStr)) return false;
    if (radarState.vendors.size > 0 && !(item.vendors || []).some(v => radarState.vendors.has(v))) return false;
    if (radarState.hasPoc && !item.has_poc) return false;
    if (radarState.hasNuclei && !item.has_nuclei) return false;
    return true;
  };

  // Separate CISA KEV and Pre-KEV Early Warning pools FIRST so neither starves the other
  const kevPool = masterCveData.filter(item => item.is_kev && matchesActiveFilters(item));
  const earlyPool = masterCveData.filter(item => {
    if (item.is_kev) return false;
    const hasPreKevSignal = item.has_poc || item.has_nuclei || item.in_news || (parseFloat(item.epss) || 0) >= 0.05;
    return hasPreKevSignal && matchesActiveFilters(item);
  });

  sortCveArray(kevPool, radarState.sort);
  sortCveArray(earlyPool, radarState.sort);

  renderExploitRadar(kevPool.slice(0, 50), earlyPool.slice(0, 50), kevPool.length, earlyPool.length);
}

function toggleVendorFilter(type, value) {
  const safeId = value.toLowerCase().replace(/\s+/g, '');
  const btn = document.getElementById(`btn-vendor-${type === 'severity' ? 'sev-' : ''}${safeId}`);
  let isActive = false;

  if (type === 'severity') {
    if (vendorState.severities.has(value)) vendorState.severities.delete(value);
    else vendorState.severities.add(value);
    isActive = vendorState.severities.has(value);
    setFilterPillVisual(btn, isActive, value);
  } else if (type === 'vendor') {
    if (vendorState.vendors.has(value)) vendorState.vendors.delete(value);
    else vendorState.vendors.add(value);
    isActive = vendorState.vendors.has(value);
    setFilterPillVisual(btn, isActive, 'default');
  }

  updateVendorFilters();
}

function clearVendorFilters() {
  vendorState.severities.clear();
  vendorState.vendors.clear();
  vendorState.sort = 'newest';

  const sortEl = document.getElementById('vendor-sort');
  if (sortEl) sortEl.value = 'newest';

  document.querySelectorAll('[id^="btn-vendor-"]').forEach(btn => setFilterPillVisual(btn, false));
  updateVendorFilters();
}

function updateVendorFilters() {
  const sortEl = document.getElementById('vendor-sort');
  if (sortEl) vendorState.sort = sortEl.value;

  let filtered = masterCveData.filter(item => {
    if (!item.vendors || item.vendors.length === 0) return false;
    if (vendorState.severities.size > 0 && !vendorState.severities.has(item.severityStr)) return false;
    if (vendorState.vendors.size > 0 && !item.vendors.some(v => vendorState.vendors.has(v))) return false;
    return true;
  });

  sortCveArray(filtered, vendorState.sort);
  renderVendorFocus(filtered.slice(0, 100));
}

// =========================================================================
// 3. SIDEBAR COLLAPSE / EXPAND LOGIC
// =========================================================================
const sidebarEl = document.getElementById('sidebar');
const chevronEl = document.getElementById('sidebar-chevron');

function toggleSidebar() {
  const isCollapsed = sidebarEl.classList.toggle('collapsed');
  if (chevronEl) {
    chevronEl.style.transform = isCollapsed ? 'rotate(180deg)' : 'rotate(0deg)';
  }
}

function expandSidebar() {
  if (sidebarEl.classList.contains('collapsed')) {
    sidebarEl.classList.remove('collapsed');
    if (chevronEl) chevronEl.style.transform = 'rotate(0deg)';
  }
}

function expandAndFocus(inputId) {
  expandSidebar();
  setTimeout(() => {
    const el = document.getElementById(inputId);
    if (el) el.focus();
  }, 160);
}

// =========================================================================
// 4. THEME SWITCHER
// =========================================================================
const sunIcon = document.getElementById('theme-icon-sun');
const moonIcon = document.getElementById('theme-icon-moon');
const sunIconCol = document.getElementById('theme-icon-sun-collapsed');
const moonIconCol = document.getElementById('theme-icon-moon-collapsed');
const themeBadge = document.getElementById('theme-mode-badge');

function syncThemeIcons(isDark) {
  if (isDark) {
    document.documentElement.classList.add('dark');
    sunIcon?.classList.remove('hidden');
    moonIcon?.classList.add('hidden');
    sunIconCol?.classList.remove('hidden');
    moonIconCol?.classList.add('hidden');
    if (themeBadge) themeBadge.textContent = 'Dark';
  } else {
    document.documentElement.classList.remove('dark');
    sunIcon?.classList.add('hidden');
    moonIcon?.classList.remove('hidden');
    sunIconCol?.classList.add('hidden');
    moonIconCol?.classList.remove('hidden');
    if (themeBadge) themeBadge.textContent = 'Light';
  }
}

function initTheme() {
  const saved = localStorage.getItem('watcher_theme');
  const isDark = saved ? saved === 'dark' : true;
  syncThemeIcons(isDark);
}

function toggleTheme() {
  const isDark = document.documentElement.classList.contains('dark');
  localStorage.setItem('watcher_theme', isDark ? 'light' : 'dark');
  syncThemeIcons(!isDark);
}

// =========================================================================
// 5. TAB NAVIGATION
// =========================================================================
function switchTab(tabName) {
  activeTab = tabName;
  ['radar', 'vendor', 'cve-search', 'news', 'brief'].forEach(t => {
    document.getElementById(`nav-${t}`)?.classList.toggle('active', t === tabName);
    document.getElementById(`view-${t}`)?.classList.toggle('hidden', t !== tabName);
  });

  document.getElementById('search-view')?.classList.add('hidden');

  const titles = {
    radar: 'EXPLOIT RADAR',
    vendor: 'VENDOR FOCUS',
    'cve-search': 'CVE LOOKUP',
    news: 'CURATED THREAT NEWS',
    brief: 'THREAT BRIEF GENERATOR'
  };
  const titleEl = document.getElementById('workspace-title');
  if (titleEl) titleEl.textContent = titles[tabName] || 'EXPLOIT RADAR';

  if (tabName === 'cve-search' && document.getElementById('search-cve-rows')?.children.length === 0) {
    addSearchCveRow();
  }

  if (tabName === 'brief' && currentBriefItems.length === 0) {
    generateThreatBrief();
  }
}

// =========================================================================
// 6. SAFE EXPANDABLE DESCRIPTION & CVSS BADGE HELPERS
// =========================================================================
function toggleReadMore(btn) {
  const wrapper = btn.parentElement;
  const shortEl = wrapper.querySelector('.short-text');
  const fullEl = wrapper.querySelector('.full-text');
  if (!shortEl || !fullEl) return;

  const isExpanding = fullEl.classList.contains('hidden');
  fullEl.classList.toggle('hidden', !isExpanding);
  shortEl.classList.toggle('hidden', isExpanding);
  btn.textContent = isExpanding ? 'Show less' : 'Read more';
}

function formatExpandableText(text, limit = 160) {
  const safeText = stripAndEscapeHtml(text);
  if (!safeText) return '<span class="italic text-slate-400">No description available.</span>';
  if (safeText.length <= limit) return `<span>${safeText}</span>`;
  const truncated = safeText.substring(0, limit).trim() + '...';
  return `
    <span>
      <span class="short-text">${truncated}</span>
      <span class="full-text hidden">${safeText}</span>
      <button type="button" onclick="toggleReadMore(this)" class="ml-1 text-indigo-500 dark:text-indigo-400 hover:underline font-semibold text-[11px] cursor-pointer">Read more</button>
    </span>
  `;
}

function getCvssSeverity(score) {
  if (score === null || score === undefined || score === '') return 'N/A';
  const val = parseFloat(score);
  if (isNaN(val)) return 'N/A';
  if (val >= 9.0) return 'Critical';
  if (val >= 7.0) return 'High';
  if (val >= 4.0) return 'Medium';
  if (val > 0) return 'Low';
  return 'None';
}

function formatCvssBadge(score, cveId) {
  const nvdUrl = `https://nvd.nist.gov/vuln/detail/${cveId}`;
  if (score === null || score === undefined || score === '' || isNaN(parseFloat(score))) {
    return `<a href="${nvdUrl}" target="_blank" rel="noopener noreferrer" class="inline-flex items-center whitespace-nowrap shrink-0 text-xs font-mono font-semibold px-2.5 py-1 rounded-full bg-slate-500/10 text-slate-400 border border-slate-400/20 hover:underline" title="Inspect on NVD">N/A</a>`;
  }
  const val = parseFloat(score);
  const severity = getCvssSeverity(val);

  let style = 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/30';
  if (val >= 9.0) {
    style = 'bg-gradient-to-r from-amber-500/20 to-rose-500/25 text-amber-700 dark:text-amber-300 border-amber-500/45 shadow-sm shadow-amber-500/10';
  } else if (val >= 7.0) {
    style = 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/40';
  } else if (val >= 4.0) {
    style = 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-300 border-yellow-500/40';
  }
  return `
    <a href="${nvdUrl}" target="_blank" rel="noopener noreferrer" class="inline-flex items-center whitespace-nowrap shrink-0 text-xs font-mono font-bold px-3 py-1 rounded-full border ${style} hover:scale-105 transition-transform" title="View CVSS Specification on NIST NVD">
      ${val.toFixed(1)} ${severity}
    </a>
  `;
}

// =========================================================================
// 7. STANDARDIZED GLASSMORPHIC CARD BUILDER
// =========================================================================
function buildStandardThreatCard(item, cardType = 'radar_kev') {
  const cveId = item.cve_id;

  const vendorName = (item.vendors && item.vendors.length > 0) ? item.vendors.join(', ') : (item.vendor || 'Unknown');
  const productName = (item.products && item.products.length > 0) ? `- ${item.products.join(', ')}` : (item.product && item.product !== 'Unknown' ? `- ${item.product}` : '');
  const vendorProduct = `${vendorName} ${productName}`.trim();

  const nvdUrl = `https://nvd.nist.gov/vuln/detail/${cveId}`;
  const cisaUrl = `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${cveId}`;
  const pocUrl = `https://github.com/nomi-sec/PoC-in-GitHub/search?q=${cveId}`;
  const nucleiUrl = `https://github.com/projectdiscovery/nuclei-templates/search?q=${cveId}`;

  let glowClass = 'vendor-card-glow';
  if (cardType === 'radar_kev' || item.is_kev) glowClass = 'kev-card-glow';
  else if (cardType === 'radar_early') glowClass = 'early-card-glow';

  const formattedDate = formatToIstDate(item.date_added || item.date || item.first_seen || '-');
  let dateWellMarkup = '';
  if ((cardType === 'radar_kev' || item.is_kev) && item.due_date) {
    dateWellMarkup = `
      <div class="recessed-box rounded-xl px-3.5 py-2 my-3 grid grid-cols-2 items-center text-[11px] font-mono">
        <div class="text-slate-500 dark:text-slate-400">
          Added: <span class="font-semibold text-slate-800 dark:text-slate-200">${formattedDate}</span>
        </div>
        <div class="text-right text-slate-500 dark:text-slate-400 border-l border-slate-300/50 dark:border-slate-700/60 pl-3">
          Due: <span class="font-semibold text-rose-600 dark:text-rose-400">${formatToIstDate(item.due_date)}</span>
        </div>
      </div>
    `;
  } else {
    dateWellMarkup = `
      <div class="recessed-box rounded-xl px-3.5 py-2 my-3 text-[11px] font-mono text-slate-500 dark:text-slate-400">
        Detected Date: <span class="font-semibold text-slate-800 dark:text-slate-200">${formattedDate}</span>
      </div>
    `;
  }

  const hasEpss = item.epss !== null && item.epss !== undefined && parseFloat(item.epss) > 0;
  const epssBadge = hasEpss
    ? `<span class="px-3 py-1 rounded-full bg-slate-500/10 dark:bg-slate-800/90 text-slate-700 dark:text-slate-200 border border-slate-300/80 dark:border-slate-700 font-mono font-semibold">
        EPSS: ${(parseFloat(item.epss) * 100).toFixed(2)}%
       </span>`
    : `<span class="px-3 py-1 rounded-full bg-slate-500/5 text-slate-400 border border-slate-300/40 dark:border-slate-800 font-mono">EPSS: -</span>`;

  const pocBadge = item.has_poc
    ? `<a href="${pocUrl}" target="_blank" rel="noopener noreferrer" class="px-3 py-1 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/40 font-semibold hover:bg-emerald-500/25 transition-colors">PoC: Available</a>`
    : `<span class="px-3 py-1 rounded-full bg-slate-500/10 text-slate-500 dark:text-slate-400 border border-slate-300/50 dark:border-slate-800">PoC: Not Available</span>`;

  const nucleiBadge = item.has_nuclei
    ? `<a href="${nucleiUrl}" target="_blank" rel="noopener noreferrer" class="px-3 py-1 rounded-full bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/40 font-semibold hover:bg-sky-500/25 transition-colors">Nuclei Template: Ready</a>`
    : `<span class="px-3 py-1 rounded-full bg-slate-500/10 text-slate-500 dark:text-slate-400 border border-slate-300/50 dark:border-slate-800">Nuclei Template: Not Ready</span>`;

  const kevBadge = (cardType === 'radar_kev' || item.is_kev)
    ? `<a href="${cisaUrl}" target="_blank" rel="noopener noreferrer" class="px-3 py-1 rounded-full bg-rose-500/20 text-rose-700 dark:text-rose-300 border border-rose-500/45 font-bold hover:bg-rose-500/30 transition-colors">CISA KEV</a>`
    : '';

  // Single or Multi-Advisory Link UI (Vendor Focus)
  const rawLinks = Array.isArray(item.advisory_links) && item.advisory_links.length > 0
    ? item.advisory_links.filter(l => l && l.url)
    : (item.advisory_url ? [{ label: 'Vendor Advisory', url: item.advisory_url }] : []);

  const sortedLinks = [...rawLinks].sort((a, b) => {
    const aMatch = vendorState.vendors.has(a.label) ? 0 : 1;
    const bMatch = vendorState.vendors.has(b.label) ? 0 : 1;
    return aMatch - bMatch;
  });

  let advisoryLinkBtn = '';
  if (cardType === 'vendor' && sortedLinks.length === 1) {
    const safeLbl = stripAndEscapeHtml(sortedLinks[0].label || 'Vendor Advisory');
    advisoryLinkBtn = `
      <a href="${sortedLinks[0].url}" target="_blank" rel="noopener noreferrer" title="Open ${safeLbl} Advisory" class="inline-flex items-center justify-center w-6 h-6 rounded-lg bg-indigo-500/10 hover:bg-indigo-500/25 text-indigo-600 dark:text-indigo-400 border border-indigo-500/30 transition-colors shrink-0">
        <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
        </svg>
      </a>`;
  } else if (cardType === 'vendor' && sortedLinks.length > 1) {
    const labelTotals = {};
    sortedLinks.forEach(l => {
      const lbl = l.label || 'Vendor Advisory';
      labelTotals[lbl] = (labelTotals[lbl] || 0) + 1;
    });
    const labelSeen = {};
    const menuItems = sortedLinks.map(lnk => {
      const rawLbl = lnk.label || 'Vendor Advisory';
      labelSeen[rawLbl] = (labelSeen[rawLbl] || 0) + 1;
      const displayLbl = labelTotals[rawLbl] > 1
        ? `${stripAndEscapeHtml(rawLbl)} #${labelSeen[rawLbl]}`
        : stripAndEscapeHtml(rawLbl);
      return `
        <a href="${lnk.url}" target="_blank" rel="noopener noreferrer" class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:bg-indigo-500/15 hover:text-indigo-600 dark:hover:text-indigo-300 transition-colors">
          <span class="truncate">${displayLbl}</span>
          <svg class="w-3 h-3 shrink-0 opacity-70" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
          </svg>
        </a>`;
    }).join('');

    advisoryLinkBtn = `
      <details class="advisory-dropdown relative inline-block shrink-0">
        <summary class="list-none cursor-pointer inline-flex items-center gap-1 whitespace-nowrap px-2 py-0.5 rounded-lg bg-indigo-500/10 hover:bg-indigo-500/25 text-indigo-600 dark:text-indigo-400 border border-indigo-500/30 text-[10px] font-bold transition-colors select-none">
          <span>${sortedLinks.length} Advisories</span>
          <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.2" d="M19 9l-7 7-7-7" />
          </svg>
        </summary>
        <div class="absolute left-0 mt-1.5 w-52 z-30 rounded-xl bg-white dark:bg-slate-900 border border-slate-300/80 dark:border-slate-700 shadow-xl p-1.5 space-y-0.5">
          ${menuItems}
        </div>
      </details>`;
  }

  return `
    <article class="neu-glass-card ${glowClass} rounded-2xl p-5 flex flex-col justify-between">
      <div>
        <div class="flex items-start justify-between gap-2 mb-1">
          <div class="flex items-center flex-wrap gap-2 min-w-0">
            <a href="${nvdUrl}" target="_blank" rel="noopener noreferrer" class="text-lg font-extrabold font-mono tracking-tight whitespace-nowrap text-slate-900 dark:text-white hover:text-indigo-600 dark:hover:text-indigo-400 transition-colors">
              ${cveId}
            </a>
            ${advisoryLinkBtn}
          </div>
          ${formatCvssBadge(item.cvss, cveId)}
        </div>
        <h3 class="text-xs font-semibold text-indigo-600 dark:text-indigo-300 mb-2.5">
          ${vendorProduct}
        </h3>
        <div class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
          ${formatExpandableText(item.description || item.vuln_name, 160)}
        </div>
        ${dateWellMarkup}
      </div>
      <div class="pt-2 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center gap-2 text-[11px]">
        ${kevBadge}
        ${epssBadge}
        ${pocBadge}
        ${nucleiBadge}
      </div>
    </article>
  `;
}

// =========================================================================
// 8. RENDERING VIEWS (RADAR, VENDORS, NEWS)
// =========================================================================
function renderExploitRadar(kevList, earlyList, totalKevCount, totalEarlyCount) {
  document.getElementById('kpi-kev-count').textContent = totalKevCount ?? kevList.length;
  document.getElementById('kpi-early-count').textContent = totalEarlyCount ?? earlyList.length;

  const kevContainer = document.getElementById('radar-kev-list');
  const earlyContainer = document.getElementById('radar-early-list');

  if (kevList.length === 0) {
    kevContainer.innerHTML = `<div class="neu-glass-card rounded-2xl p-8 text-center text-xs text-slate-400">No CISA KEV entries match your active filters.</div>`;
  } else {
    kevContainer.innerHTML = kevList.map(item => buildStandardThreatCard(item, 'radar_kev')).join('');
  }

  if (earlyList.length === 0) {
    earlyContainer.innerHTML = `<div class="neu-glass-card rounded-2xl p-8 text-center text-xs text-slate-400">No Pre-KEV Early Warning signals match your active filters.</div>`;
  } else {
    earlyContainer.innerHTML = earlyList.map(item => buildStandardThreatCard(item, 'radar_early')).join('');
  }
}

function renderVendorFocus(filteredItems) {
  const container = document.getElementById('vendor-grid');

  if (filteredItems.length === 0) {
    container.innerHTML = `<div class="col-span-full neu-glass-card rounded-2xl p-10 text-center text-sm text-slate-400">No advisories matched the current vendor & severity filters.</div>`;
    return;
  }

  container.innerHTML = filteredItems.map(item => buildStandardThreatCard(item, 'vendor')).join('');
}

function renderNewsSourcePills() {
  const container = document.getElementById('news-source-pills');
  if (!container) return;
  const sources = ['All', ...configuredNewsSources];

  container.innerHTML = sources.map(s => {
    const isActive = s === selectedNewsSource;
    return `
      <button 
        onclick="filterNewsSource('${s.replace(/'/g, "\\'")}')" 
        class="px-3 py-1 rounded-xl text-xs font-bold transition-all cursor-pointer ${
          isActive
            ? 'bg-indigo-600 dark:bg-indigo-600 text-white dark:text-white border border-indigo-400 shadow-md shadow-indigo-500/30 ring-2 ring-indigo-400/40'
            : 'border border-slate-300/60 dark:border-slate-700/70 bg-white/50 dark:bg-slate-800/50 text-slate-600 dark:text-slate-300 hover:border-indigo-500/40'
        }"
      >
        ${s}
      </button>
    `;
  }).join('');
}

function filterNewsSource(sName) {
  selectedNewsSource = sName;
  renderNewsSourcePills();
  renderNewsView();
}

function toggleNewsVendorFilter(vendorName) {
  const safeId = vendorName.toLowerCase().replace(/\s+/g, '');
  const btn = document.getElementById(`btn-news-vendor-${safeId}`);
  if (selectedNewsVendors.has(vendorName)) selectedNewsVendors.delete(vendorName);
  else selectedNewsVendors.add(vendorName);

  setFilterPillVisual(btn, selectedNewsVendors.has(vendorName), 'default');
  renderNewsView();
}

function renderNewsView() {
  const container = document.getElementById('news-grid');
  if (!container) return;

  let filtered = newsData || [];
  if (selectedNewsSource !== 'All') {
    filtered = filtered.filter(n => (n.source || '').toLowerCase() === selectedNewsSource.toLowerCase());
  }

  if (selectedNewsVendors.size > 0) {
    filtered = filtered.filter(n => {
      const artVendors = n.vendors || n.matched_vendors || [];
      return artVendors.some(v => selectedNewsVendors.has(v));
    });
  }

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="col-span-full neu-glass-card rounded-2xl p-10 text-center text-sm text-slate-400">
        No curated articles found for the selected source and vendor filters.
      </div>
    `;
    return;
  }

  container.innerHTML = filtered.map(article => {
    const articleUrl = article.url || article.link || '#';
    const snippetText = article.snippet || article.description || article.summary || article.title || '';
    const pubIst = formatToIstDate(article.published, true);
    const vendorsList = article.vendors || article.matched_vendors || [];

    return `
      <article class="neu-glass-card vendor-card-glow rounded-2xl p-5 flex flex-col justify-between">
        <div>
          <div class="flex items-center justify-between text-[11px] font-mono text-slate-400 mb-2">
            <span class="font-bold text-indigo-600 dark:text-indigo-400 uppercase tracking-wider">${article.source}</span>
            <span>${pubIst}</span>
          </div>

          <a href="${articleUrl}" target="_blank" rel="noopener noreferrer" class="text-base font-bold text-slate-900 dark:text-white hover:text-indigo-600 dark:hover:text-indigo-400 transition-colors block mb-2.5 leading-snug">
            ${stripAndEscapeHtml(article.title)}
          </a>

          <div class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed mb-4">
            ${formatExpandableText(snippetText, 180)}
          </div>
        </div>

        <div class="pt-3 border-t border-slate-200/70 dark:border-slate-800/80 flex flex-wrap items-center gap-2 text-[11px]">
          ${(article.matched_cves || []).map(cve => `
            <a href="https://nvd.nist.gov/vuln/detail/${cve}" target="_blank" rel="noopener noreferrer" class="font-mono font-bold px-2.5 py-1 rounded-full bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 border border-indigo-500/30 hover:underline">
              ${cve}
            </a>
          `).join('')}
          ${vendorsList.map(v => `
            <span class="px-2.5 py-1 rounded-full bg-slate-500/10 text-slate-600 dark:text-slate-300 border border-slate-300/50 dark:border-slate-700 font-medium">
              ${v}
            </span>
          `).join('')}
        </div>
      </article>
    `;
  }).join('');
}

// =========================================================================
// 9. THREAT BRIEF GENERATOR (GLOBAL + TIME RANGE + MULTI-FILTER + SMART BRIEF)
// =========================================================================
let briefMode = 'top5'; // 'top5' | 'top10' | 'custom'
let currentBriefItems = [];
let currentBriefOverviewHtml = '';
let currentBriefOverviewPlain = '';

function setBriefMode(mode) {
  briefMode = mode;
  ['top5', 'top10', 'custom'].forEach(m => {
    const btn = document.getElementById(`brief-mode-${m}`);
    if (!btn) return;
    if (m === mode) {
      btn.className = 'px-4 py-2 rounded-xl text-xs font-bold transition-all bg-indigo-600 text-white shadow-md shadow-indigo-500/30 cursor-pointer';
    } else {
      btn.className = 'px-4 py-2 rounded-xl text-xs font-bold transition-all neu-glass-card text-slate-600 dark:text-slate-300 hover:border-indigo-500/40 cursor-pointer';
    }
  });

  document.getElementById('brief-auto-filters')?.classList.toggle('hidden', mode === 'custom');
  const customBuilder = document.getElementById('brief-custom-builder');
  if (customBuilder) {
    customBuilder.classList.toggle('hidden', mode !== 'custom');
    if (mode === 'custom' && document.getElementById('custom-cve-rows')?.children.length === 0) {
      addCustomCveRow();
    }
  }
}

function setBriefTimeRange(days) {
  briefFilterState.timeRange = days;
  [1, 7, 30, 'all'].forEach(d => {
    const btn = document.getElementById(`btn-brief-time-${d}`);
    setFilterPillVisual(btn, d === days, 'default');
  });
  generateThreatBrief();
}

function toggleBriefFilter(type, value) {
  const safeId = value.toLowerCase().replace(/\s+/g, '');
  const btn = document.getElementById(`btn-brief-${type === 'severity' ? 'sev' : 'vendor'}-${safeId}`);

  if (type === 'severity') {
    if (briefFilterState.severities.has(value)) briefFilterState.severities.delete(value);
    else briefFilterState.severities.add(value);
    setFilterPillVisual(btn, briefFilterState.severities.has(value), value);
  } else if (type === 'vendor') {
    if (briefFilterState.vendors.has(value)) briefFilterState.vendors.delete(value);
    else briefFilterState.vendors.add(value);
    setFilterPillVisual(btn, briefFilterState.vendors.has(value), 'default');
  }
  generateThreatBrief();
}

function clearBriefFilters() {
  briefFilterState.severities.clear();
  briefFilterState.vendors.clear();
  briefFilterState.timeRange = 30;

  document.querySelectorAll('[id^="btn-brief-sev-"], [id^="btn-brief-vendor-"]').forEach(btn => {
    setFilterPillVisual(btn, false);
  });
  [1, 7, 30, 'all'].forEach(d => {
    setFilterPillVisual(document.getElementById(`btn-brief-time-${d}`), d === 30, 'default');
  });

  generateThreatBrief();
}

function addCustomCveRow(yearVal = '', idVal = '') {
  const container = document.getElementById('custom-cve-rows');
  if (!container) return;

  const row = document.createElement('div');
  row.className = 'custom-cve-row neu-inset rounded-xl p-1.5 flex items-center gap-1';

  row.innerHTML = `
    <span class="font-mono text-xs font-bold text-indigo-600 dark:text-indigo-400 pl-1.5 shrink-0">CVE-</span>
    <input type="text" placeholder="Year" maxlength="4" value="${yearVal}" inputmode="numeric" class="custom-cve-year w-12 bg-white/70 dark:bg-slate-900/80 border border-slate-300/60 dark:border-slate-700/70 rounded-lg px-1 py-1 text-center font-mono text-xs font-semibold focus:outline-none focus:border-indigo-500 text-slate-800 dark:text-slate-100 shrink-0" />
    <span class="font-mono text-slate-400 text-xs shrink-0">-</span>
    <input type="text" placeholder="ID" maxlength="7" value="${idVal}" inputmode="numeric" class="custom-cve-id w-16 bg-white/70 dark:bg-slate-900/80 border border-slate-300/60 dark:border-slate-700/70 rounded-lg px-1.5 py-1 text-center font-mono text-xs font-semibold focus:outline-none focus:border-indigo-500 text-slate-800 dark:text-slate-100 shrink-0" />
    <button type="button" onclick="addCustomCveRow()" title="Add another CVE" class="p-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white shadow-sm transition-all shrink-0 cursor-pointer">
      <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M12 4v16m8-8H4" /></svg>
    </button>
    <button type="button" onclick="removeCustomCveRow(this)" title="Remove row" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-slate-400 hover:text-rose-500 transition-all shrink-0 cursor-pointer">✕</button>
  `;

  const yearInput = row.querySelector('.custom-cve-year');
  const idInput = row.querySelector('.custom-cve-id');
  yearInput.addEventListener('input', (e) => {
    if (e.target.value.length === 4) idInput.focus();
  });

  container.appendChild(row);
  yearInput.focus();
}

function removeCustomCveRow(btn) {
  const container = document.getElementById('custom-cve-rows');
  if (!container) return;
  if (container.children.length > 1) {
    btn.closest('.custom-cve-row').remove();
  } else {
    const row = btn.closest('.custom-cve-row');
    row.querySelector('.custom-cve-year').value = '';
    row.querySelector('.custom-cve-id').value = '';
  }
}

function getLocalCvePoolMap() {
  const map = new Map();
  masterCveData.forEach(item => {
    const cid = item.cve_id.toUpperCase();
    map.set(cid, {
      cve_id: cid,
      date_added: item.date_added || '-',
      cvss: item.cvss,
      description: item.description || '',
      vendors: item.vendors || [],
      vendor: (item.vendors && item.vendors.length > 0) ? item.vendors.join(', ') : 'Unknown',
      product: (item.products && item.products.length > 0) ? item.products.join(', ') : 'Unknown',
      epss: item.epss,
      is_kev: Boolean(item.is_kev),
      has_nuclei: Boolean(item.has_nuclei),
      has_poc: Boolean(item.has_poc)
    });
  });
  return map;
}

async function fetchAndValidateCustomCve(cveId, localMap) {
  const upperId = cveId.toUpperCase();
  if (localMap.has(upperId)) {
    return localMap.get(upperId);
  }

  const parts = upperId.split('-');
  if (parts.length !== 3) return null;
  const year = parts[1];
  const num = parts[2];
  const prefix = num.length > 3 ? num.slice(0, -3) + 'xxx' : '0xxx';

  const cveListUrl = `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${year}/${prefix}/${upperId}.json`;

  try {
    const res = await fetch(cveListUrl);
    if (!res.ok) return null;
    const data = await res.json();

    const state = data?.cveMetadata?.state || '';
    if (state.toUpperCase() === 'REJECTED') return null;

    const containers = data.containers || {};
    const cna = containers.cna || {};

    let desc = '';
    for (const d of (cna.descriptions || [])) {
      if ((d.lang || 'en').startsWith('en')) {
        desc = d.value || '';
        break;
      }
    }

    let vendor = 'Unknown';
    let product = 'Unknown';
    const affList = [...(cna.affected || [])];
    for (const adp of (containers.adp || [])) {
      if (Array.isArray(adp.affected)) affList.push(...adp.affected);
    }
    for (const aff of affList) {
      if (vendor === 'Unknown' && aff.vendor && !['n/a', 'unknown'].includes(aff.vendor.toLowerCase())) vendor = aff.vendor;
      if (product === 'Unknown' && aff.product && !['n/a', 'unknown'].includes(aff.product.toLowerCase())) product = aff.product;
    }

    let cvss = null;
    const allMetrics = [...(cna.metrics || [])];
    for (const adp of (containers.adp || [])) {
      if (Array.isArray(adp.metrics)) allMetrics.push(...adp.metrics);
    }
    for (const tier of [['cvssV3_1', 'cvssV3_0'], ['cvssV4_0', 'cvssV2_0']]) {
      for (const k of tier) {
        for (const m of allMetrics) {
          if (m && m[k] && m[k].baseScore !== undefined) {
            cvss = parseFloat(m[k].baseScore);
            break;
          }
        }
        if (cvss !== null) break;
      }
      if (cvss !== null) break;
    }

    const pubRaw = data?.cveMetadata?.datePublished || '';
    const dateAdded = pubRaw ? pubRaw.slice(0, 10) : '-';

    let epss = null;
    try {
      const epssRes = await fetch(`https://api.first.org/data/v1/epss?cve=${upperId}`);
      if (epssRes.ok) {
        const epssJson = await epssRes.json();
        if (epssJson.data && epssJson.data.length > 0) epss = parseFloat(epssJson.data[0].epss);
      }
    } catch (_) {}

    return {
      cve_id: upperId,
      date_added: dateAdded,
      cvss,
      description: desc || 'No description provided.',
      vendors: vendor !== 'Unknown' ? [vendor] : [],
      vendor,
      product,
      epss,
      is_kev: false,
      has_nuclei: false,
      has_poc: false
    };
  } catch (_) {
    return null;
  }
}

async function generateThreatBrief() {
  const btnText = document.getElementById('btn-generate-text');
  const invalidBanner = document.getElementById('brief-invalid-banner');
  if (invalidBanner) invalidBanner.classList.add('hidden');
  if (btnText) btnText.textContent = 'Generating...';

  const localMap = getLocalCvePoolMap();
  let selectedItems = [];
  const invalidCves = [];

  if (briefMode === 'top5' || briefMode === 'top10') {
    const limit = briefMode === 'top5' ? 5 : 10;
    let pool = Array.from(localMap.values());

    if (briefFilterState.severities.size > 0) {
      pool = pool.filter(i => briefFilterState.severities.has(getCvssSeverity(i.cvss)));
    }

    if (briefFilterState.vendors.size > 0) {
      pool = pool.filter(i => (i.vendors || []).some(v => briefFilterState.vendors.has(v)));
    }

    if (briefFilterState.timeRange !== 'all') {
      const cutoff = new Date();
      cutoff.setDate(cutoff.getDate() - Number(briefFilterState.timeRange));
      const cutoffStr = cutoff.toISOString().slice(0, 10);
      pool = pool.filter(i => (i.date_added || '') >= cutoffStr);
    }

    selectedItems = pool
      .map(item => ({ ...item, priorityScore: computeThreatPriorityScore(item) }))
      .sort((a, b) => {
        if (b.priorityScore !== a.priorityScore) return b.priorityScore - a.priorityScore;
        return (b.date_added || '').localeCompare(a.date_added || '');
      })
      .slice(0, limit);
  } else {
    const rows = document.querySelectorAll('#custom-cve-rows .custom-cve-row');
    const requestedIds = [];

    rows.forEach(r => {
      const y = (r.querySelector('.custom-cve-year')?.value || '').trim();
      const id = (r.querySelector('.custom-cve-id')?.value || '').trim();
      if (!y && !id) return;
      const candidate = `CVE-${y}-${id}`.toUpperCase();
      if (!/^CVE-\d{4}-\d{4,7}$/.test(candidate)) {
        invalidCves.push(candidate);
      } else if (!requestedIds.includes(candidate)) {
        requestedIds.push(candidate);
      }
    });

    for (const cid of requestedIds) {
      const resolved = await fetchAndValidateCustomCve(cid, localMap);
      if (resolved) {
        selectedItems.push({ ...resolved, priorityScore: computeThreatPriorityScore(resolved) });
      } else {
        invalidCves.push(cid);
      }
    }
  }

  if (btnText) btnText.textContent = 'Generate Brief';

  if (invalidCves.length > 0 && invalidBanner) {
    invalidBanner.textContent = `Excluded invalid or unpublished CVE IDs: ${invalidCves.join(', ')}`;
    invalidBanner.classList.remove('hidden');
  }

  currentBriefItems = selectedItems;
  renderBriefReport(selectedItems);
}

// Context-Aware Smart Executive Narrative Generator
function buildSmartNarrative(items) {
  const total = items.length;

  if (total === 1) {
    const c = items[0];
    const sev = getCvssSeverity(c.cvss);
    const scoreStr = c.cvss ? `${parseFloat(c.cvss).toFixed(1)} (${sev})` : 'Unscored';
    const epssPct = c.epss ? `${(parseFloat(c.epss) * 100).toFixed(2)}%` : 'low/unrated';
    const targetName = c.product && c.product !== 'Unknown' ? `${c.vendor} (${c.product})` : c.vendor;

    const signalParts = [];
    if (c.is_kev) signalParts.push('confirmed active exploitation in the wild (<strong>CISA KEV</strong>)');
    if (c.has_poc) signalParts.push('publicly available Proof-of-Concept (PoC) exploit code on GitHub');
    if (c.has_nuclei) signalParts.push('an automated Nuclei detection template');

    const telemetryHtml = signalParts.length > 0
      ? `Active threat telemetry flags ${signalParts.join(', ')}, alongside a 30-day exploitation probability (EPSS) of <strong>${epssPct}</strong>.`
      : `Current threat telemetry indicates <strong>no confirmed active exploitation</strong> in the CISA KEV catalog and no public weaponized PoC code or Nuclei templates at this time (EPSS probability: <strong>${epssPct}</strong>).`;

    let actionHtml = '';
    if (c.is_kev || c.has_poc || sev === 'Critical') {
      actionHtml = `<strong>Recommended Action:</strong> Prioritize emergency patching or compensating controls for <strong>${c.cve_id}</strong> immediately due to elevated exploitation risk.`;
    } else if (sev === 'High') {
      actionHtml = `<strong>Recommended Action:</strong> Schedule expedited patching for <strong>${c.cve_id}</strong> within your upcoming maintenance window and monitor vendor advisories for emerging exploit activity.`;
    } else {
      actionHtml = `<strong>Recommended Action:</strong> Address <strong>${c.cve_id}</strong> during standard scheduled patch management cycles, as there is currently no evidence of active weaponization in the wild.`;
    }

    const html = `
      <p><strong>Vulnerability Assessment:</strong> This brief evaluates <strong>${c.cve_id}</strong>, a <strong>${sev}</strong> severity advisory (CVSS ${scoreStr}) impacting <strong>${targetName}</strong>. ${telemetryHtml}</p>
      <p>${actionHtml}</p>
    `;
    const plain = tmpStripHtml(html);
    return { html, plain };
  }

  const critCount = items.filter(i => getCvssSeverity(i.cvss) === 'Critical').length;
  const highCount = items.filter(i => getCvssSeverity(i.cvss) === 'High').length;
  const medCount = items.filter(i => getCvssSeverity(i.cvss) === 'Medium').length;
  const lowCount = items.filter(i => getCvssSeverity(i.cvss) === 'Low').length;
  const kevCount = items.filter(i => i.is_kev).length;
  const pocCount = items.filter(i => i.has_poc).length;
  const nucleiCount = items.filter(i => i.has_nuclei).length;

  const vendors = [...new Set(items.flatMap(i => (i.vendors && i.vendors.length ? i.vendors : [i.vendor])).filter(v => v && v !== 'Unknown'))];
  const vendorSummary = vendors.length > 0 ? vendors.slice(0, 6).join(', ') : 'tracked enterprise ecosystems';

  const sevBreakdown = [];
  if (critCount > 0) sevBreakdown.push(`<strong>${critCount} Critical</strong>`);
  if (highCount > 0) sevBreakdown.push(`<strong>${highCount} High</strong>`);
  if (medCount > 0) sevBreakdown.push(`<strong>${medCount} Medium</strong>`);
  if (lowCount > 0) sevBreakdown.push(`<strong>${lowCount} Low</strong>`);
  const sevText = sevBreakdown.length > 0 ? sevBreakdown.join(', ') : 'unscored advisories';

  const signalBreakdown = [];
  if (kevCount > 0) signalBreakdown.push(`<strong>${kevCount}</strong> confirmed exploited in the wild (<strong>CISA KEV</strong>)`);
  if (pocCount > 0) signalBreakdown.push(`<strong>${pocCount}</strong> with public GitHub PoC exploits`);
  if (nucleiCount > 0) signalBreakdown.push(`<strong>${nucleiCount}</strong> with automated Nuclei templates`);

  const telemetrySentence = signalBreakdown.length > 0
    ? `Active threat intelligence identifies ${signalBreakdown.join(', ')}.`
    : `None of the selected advisories currently exhibit confirmed in-the-wild exploitation (CISA KEV) or public weaponized PoC repositories.`;

  const topCve = items[0];
  const topScore = topCve.cvss ? `${parseFloat(topCve.cvss).toFixed(1)} (${getCvssSeverity(topCve.cvss)})` : 'N/A';

  const prioritySentence = (kevCount > 0 || pocCount > 0 || critCount > 0)
    ? `<strong>Key Prioritization Insight:</strong> Remediation teams should prioritize <strong>${topCve.cve_id}</strong> (${topCve.vendor}, CVSS ${topScore})${kevCount > 0 ? ' alongside all CISA KEV cataloged vulnerabilities' : ''}, where active exploitation signals or critical impact scores pose immediate operational risk.`
    : `<strong>Key Prioritization Insight:</strong> With no active exploitation or public PoCs detected across this group, remediation can proceed in order of CVSS severity starting with <strong>${topCve.cve_id}</strong> (${topCve.vendor}, CVSS ${topScore}) under standard patching SLAs.`;

  const html = `
    <p><strong>Executive Threat Overview:</strong> This brief analyzes <strong>${total}</strong> vulnerabilities impacting <strong>${vendorSummary}</strong>, comprising ${sevText} severity ratings. ${telemetrySentence}</p>
    <p>${prioritySentence}</p>
  `;
  const plain = tmpStripHtml(html);
  return { html, plain };
}

function tmpStripHtml(htmlStr) {
  const d = document.createElement('div');
  d.innerHTML = htmlStr;
  return (d.textContent || d.innerText || '').replace(/\s+/g, ' ').trim();
}

function renderBriefReport(items) {
  const tsEl = document.getElementById('brief-report-timestamp');
  const overviewEl = document.getElementById('brief-overview-text');
  const tbodyEl = document.getElementById('brief-table-body');

  const nowStr = formatToIstDate(new Date().toISOString(), true);
  if (tsEl) tsEl.textContent = `Generated: ${nowStr}`;

  if (!items || items.length === 0) {
    currentBriefOverviewHtml = '<p>No vulnerabilities matched the selected scope, time range, and filter criteria.</p>';
    currentBriefOverviewPlain = 'No vulnerabilities matched the selected scope, time range, and filter criteria.';
    if (overviewEl) overviewEl.innerHTML = currentBriefOverviewHtml;
    if (tbodyEl) {
      tbodyEl.innerHTML = `<tr><td colspan="10" class="py-8 text-center text-slate-400">No CVEs matched your filters. Try expanding the Time Range (e.g., Last 30 Days or All Time) or clearing vendor/severity filters.</td></tr>`;
    }
    return;
  }

  const narrative = buildSmartNarrative(items);
  currentBriefOverviewHtml = narrative.html;
  currentBriefOverviewPlain = narrative.plain;
  if (overviewEl) overviewEl.innerHTML = currentBriefOverviewHtml;

  if (tbodyEl) {
    tbodyEl.innerHTML = items.map(item => {
      const cveId = item.cve_id;
      const nvdUrl = `https://nvd.nist.gov/vuln/detail/${cveId}`;
      const scoreVal = (item.cvss !== null && item.cvss !== undefined && !isNaN(parseFloat(item.cvss))) ? parseFloat(item.cvss).toFixed(1) : 'N/A';
      const severity = getCvssSeverity(item.cvss);

      let sevBadgeStyle = 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/30';
      if (severity === 'Critical') sevBadgeStyle = 'bg-rose-500/20 text-rose-700 dark:text-rose-300 border-rose-500/40';
      else if (severity === 'High') sevBadgeStyle = 'bg-orange-500/20 text-orange-700 dark:text-orange-300 border-orange-500/40';
      else if (severity === 'Medium') sevBadgeStyle = 'bg-amber-500/20 text-amber-700 dark:text-amber-300 border-amber-500/40';

      const affected = item.product && item.product !== 'Unknown' ? `${item.vendor} - ${item.product}` : (item.vendor || 'Unknown');
      const epssText = (item.epss !== null && item.epss !== undefined && parseFloat(item.epss) > 0) ? `${(parseFloat(item.epss) * 100).toFixed(2)}%` : '-';

      return `
        <tr class="hover:bg-indigo-500/5 transition-colors align-top">
          <td class="py-3 px-3.5 font-mono font-bold whitespace-nowrap"><a href="${nvdUrl}" target="_blank" rel="noopener noreferrer" class="text-indigo-600 dark:text-indigo-400 hover:underline">${cveId}</a></td>
          <td class="py-3 px-3.5 font-mono whitespace-nowrap text-slate-600 dark:text-slate-300">${formatToIstDate(item.date_added)}</td>
          <td class="py-3 px-3.5 font-mono font-bold whitespace-nowrap">${scoreVal}</td>
          <td class="py-3 px-3.5 whitespace-nowrap"><span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${sevBadgeStyle}">${severity}</span></td>
          <td class="py-3 px-3.5 text-slate-600 dark:text-slate-300 leading-relaxed min-w-[260px]">${formatExpandableText(item.description, 140)}</td>
          <td class="py-3 px-3.5 font-semibold text-slate-800 dark:text-slate-200">${affected}</td>
          <td class="py-3 px-3.5 font-mono whitespace-nowrap">${epssText}</td>
          <td class="py-3 px-3.5 whitespace-nowrap font-semibold ${item.is_kev ? 'text-rose-600 dark:text-rose-400' : 'text-slate-400'}">${item.is_kev ? 'Yes (In KEV)' : 'No'}</td>
          <td class="py-3 px-3.5 whitespace-nowrap font-semibold ${item.has_nuclei ? 'text-sky-600 dark:text-sky-400' : 'text-slate-400'}">${item.has_nuclei ? 'Ready' : 'Not Ready'}</td>
          <td class="py-3 px-3.5 whitespace-nowrap font-semibold ${item.has_poc ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}">${item.has_poc ? 'Available' : 'Not Available'}</td>
        </tr>
      `;
    }).join('');
  }
}

function buildExportableHtmlBrief() {
  const rowsHtml = currentBriefItems.map(item => {
    const cveId = item.cve_id;
    const scoreVal = (item.cvss !== null && item.cvss !== undefined && !isNaN(parseFloat(item.cvss))) ? parseFloat(item.cvss).toFixed(1) : 'N/A';
    const severity = getCvssSeverity(item.cvss);
    const affected = item.product && item.product !== 'Unknown' ? `${item.vendor} - ${item.product}` : (item.vendor || 'Unknown');
    const epssText = (item.epss !== null && item.epss !== undefined && parseFloat(item.epss) > 0) ? `${(parseFloat(item.epss) * 100).toFixed(2)}%` : '-';

    return `
      <tr>
        <td style="border:1px solid #cbd5e1;padding:8px;font-family:monospace;font-weight:bold;"><a href="https://nvd.nist.gov/vuln/detail/${cveId}">${cveId}</a></td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${formatToIstDate(item.date_added)}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;font-weight:bold;">${scoreVal}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;font-weight:bold;">${severity}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${stripAndEscapeHtml(item.description)}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${affected}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${epssText}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${item.is_kev ? 'Yes' : 'No'}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${item.has_nuclei ? 'Ready' : 'Not Ready'}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${item.has_poc ? 'Available' : 'Not Available'}</td>
      </tr>
    `;
  }).join('');

  return `
    <div>
      <h3>Watcher Vulnerability Intelligence Brief</h3>
      ${currentBriefOverviewHtml}
      <table style="border-collapse:collapse;width:100%;font-size:12px;margin-top:12px;">
        <thead>
          <tr style="background-color:#1e293b;color:#ffffff;text-align:left;">
            <th style="border:1px solid #cbd5e1;padding:8px;">Vulnerability (CVE ID)</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">Date Added</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">CVSS (v3.x) Score</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">Severity</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">Description</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">Affected Products</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">EPSS Score</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">CISA KEV</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">Nuclei Template</th>
            <th style="border:1px solid #cbd5e1;padding:8px;">PoC in GitHub</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>
    </div>
  `;
}

async function copyThreatBrief() {
  if (!currentBriefItems || currentBriefItems.length === 0) return;
  const htmlContent = buildExportableHtmlBrief();
  const copyBtnText = document.getElementById('btn-copy-text');

  const mdRows = currentBriefItems.map(i => {
    const scoreVal = (i.cvss !== null && i.cvss !== undefined && !isNaN(parseFloat(i.cvss))) ? parseFloat(i.cvss).toFixed(1) : 'N/A';
    const sev = getCvssSeverity(i.cvss);
    const aff = i.product && i.product !== 'Unknown' ? `${i.vendor} - ${i.product}` : (i.vendor || 'Unknown');
    const epss = (i.epss !== null && i.epss !== undefined && parseFloat(i.epss) > 0) ? `${(parseFloat(i.epss) * 100).toFixed(2)}%` : '-';
    return `| ${i.cve_id} | ${formatToIstDate(i.date_added)} | ${scoreVal} | ${sev} | ${stripAndEscapeHtml(i.description).replace(/\|/g, ' ')} | ${aff} | ${epss} | ${i.is_kev ? 'Yes' : 'No'} | ${i.has_nuclei ? 'Ready' : 'Not Ready'} | ${i.has_poc ? 'Available' : 'Not Available'} |`;
  }).join('\n');

  const plainContent = `Watcher Vulnerability Intelligence Brief\n\n${currentBriefOverviewPlain}\n\n| Vulnerability (CVE ID) | Date Added | CVSS (v3.x) Score | Severity | Description | Affected Products | EPSS Score | CISA KEV | Nuclei Template | PoC in GitHub |\n|---|---|---|---|---|---|---|---|---|---|\n${mdRows}`;

  try {
    if (window.ClipboardItem) {
      const item = new ClipboardItem({
        'text/html': new Blob([htmlContent], { type: 'text/html' }),
        'text/plain': new Blob([plainContent], { type: 'text/plain' })
      });
      await navigator.clipboard.write([item]);
    } else {
      await navigator.clipboard.writeText(plainContent);
    }
    if (copyBtnText) {
      copyBtnText.textContent = 'Copied!';
      setTimeout(() => { copyBtnText.textContent = 'Copy Brief'; }, 2000);
    }
  } catch (_) {
    await navigator.clipboard.writeText(plainContent);
  }
}

// =========================================================================
// 10. DEDICATED CVE SEARCH & TABLE GENERATOR
// =========================================================================
let currentCveTableItems = [];

function addSearchCveRow(yearVal = '', idVal = '') {
  const container = document.getElementById('search-cve-rows');
  if (!container) return;

  const row = document.createElement('div');
  row.className = 'search-cve-row neu-inset rounded-xl p-1.5 flex items-center gap-1';

  row.innerHTML = `
    <span class="font-mono text-xs font-bold text-indigo-600 dark:text-indigo-400 pl-1.5 shrink-0">CVE-</span>
    <input type="text" placeholder="Year" maxlength="4" value="${yearVal}" inputmode="numeric" class="search-cve-year w-12 bg-white/70 dark:bg-slate-900/80 border border-slate-300/60 dark:border-slate-700/70 rounded-lg px-1 py-1 text-center font-mono text-xs font-semibold focus:outline-none focus:border-indigo-500 text-slate-800 dark:text-slate-100 shrink-0" />
    <span class="font-mono text-slate-400 text-xs shrink-0">-</span>
    <input type="text" placeholder="ID" maxlength="7" value="${idVal}" inputmode="numeric" class="search-cve-id w-16 bg-white/70 dark:bg-slate-900/80 border border-slate-300/60 dark:border-slate-700/70 rounded-lg px-1.5 py-1 text-center font-mono text-xs font-semibold focus:outline-none focus:border-indigo-500 text-slate-800 dark:text-slate-100 shrink-0" />
    <button type="button" onclick="addSearchCveRow()" title="Add another CVE" class="p-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white shadow-sm transition-all shrink-0 cursor-pointer">
      <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M12 4v16m8-8H4" /></svg>
    </button>
    <button type="button" onclick="removeSearchCveRow(this)" title="Remove row" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-slate-400 hover:text-rose-500 transition-all shrink-0 cursor-pointer">✕</button>
  `;

  const yearInput = row.querySelector('.search-cve-year');
  const idInput = row.querySelector('.search-cve-id');
  yearInput.addEventListener('input', (e) => {
    if (e.target.value.length === 4) idInput.focus();
  });
  idInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') executeCveSearchTable();
  });

  container.appendChild(row);
  yearInput.focus();
}

function removeSearchCveRow(btn) {
  const container = document.getElementById('search-cve-rows');
  if (!container) return;
  if (container.children.length > 1) {
    btn.closest('.search-cve-row').remove();
  } else {
    const row = btn.closest('.search-cve-row');
    row.querySelector('.search-cve-year').value = '';
    row.querySelector('.search-cve-id').value = '';
  }
}

async function executeCveSearchTable() {
  const btnText = document.getElementById('btn-cve-search-text');
  const invalidBanner = document.getElementById('cve-search-invalid-banner');
  const tbodyEl = document.getElementById('cve-search-table-body');
  const countBadge = document.getElementById('cve-search-count');

  if (invalidBanner) invalidBanner.classList.add('hidden');
  if (btnText) btnText.textContent = 'Searching...';

  const rows = document.querySelectorAll('#search-cve-rows .search-cve-row');
  const requestedIds = [];
  const invalidCves = [];

  rows.forEach(r => {
    const y = (r.querySelector('.search-cve-year')?.value || '').trim();
    const id = (r.querySelector('.search-cve-id')?.value || '').trim();
    if (!y && !id) return;
    const candidate = `CVE-${y}-${id}`.toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(candidate)) {
      invalidCves.push(candidate);
    } else if (!requestedIds.includes(candidate)) {
      requestedIds.push(candidate);
    }
  });

  if (requestedIds.length === 0) {
    if (btnText) btnText.textContent = 'Generate Table';
    alert('Please enter at least one valid CVE ID.');
    return;
  }

  const localMap = getLocalCvePoolMap();
  const resolvedItems = [];

  for (const cid of requestedIds) {
    const resolved = await fetchAndValidateCustomCve(cid, localMap);
    if (resolved) {
      resolvedItems.push(resolved);
    } else {
      invalidCves.push(cid);
    }
  }

  if (btnText) btnText.textContent = 'Generate Table';

  if (invalidCves.length > 0 && invalidBanner) {
    invalidBanner.textContent = `Excluded invalid or unpublished CVE IDs: ${invalidCves.join(', ')}`;
    invalidBanner.classList.remove('hidden');
  }

  currentCveTableItems = resolvedItems;
  if (countBadge) countBadge.textContent = `${resolvedItems.length} entr${resolvedItems.length === 1 ? 'y' : 'ies'}`;

  if (resolvedItems.length === 0) {
    tbodyEl.innerHTML = `<tr><td colspan="10" class="py-8 text-center text-slate-400">No valid vulnerability records found for the requested CVE IDs.</td></tr>`;
    return;
  }

  tbodyEl.innerHTML = resolvedItems.map(item => {
    const cveId = item.cve_id;
    const nvdUrl = `https://nvd.nist.gov/vuln/detail/${cveId}`;
    const scoreVal = (item.cvss !== null && item.cvss !== undefined && !isNaN(parseFloat(item.cvss))) ? parseFloat(item.cvss).toFixed(1) : 'N/A';
    const severity = getCvssSeverity(item.cvss);

    let sevBadgeStyle = 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/30';
    if (severity === 'Critical') sevBadgeStyle = 'bg-rose-500/20 text-rose-700 dark:text-rose-300 border-rose-500/40';
    else if (severity === 'High') sevBadgeStyle = 'bg-orange-500/20 text-orange-700 dark:text-orange-300 border-orange-500/40';
    else if (severity === 'Medium') sevBadgeStyle = 'bg-amber-500/20 text-amber-700 dark:text-amber-300 border-amber-500/40';

    const affected = item.product && item.product !== 'Unknown' ? `${item.vendor} - ${item.product}` : (item.vendor || 'Unknown');
    const epssText = (item.epss !== null && item.epss !== undefined && parseFloat(item.epss) > 0) ? `${(parseFloat(item.epss) * 100).toFixed(2)}%` : '-';

    return `
      <tr class="hover:bg-indigo-500/5 transition-colors align-top">
        <td class="py-3 px-3.5 font-mono font-bold whitespace-nowrap"><a href="${nvdUrl}" target="_blank" rel="noopener noreferrer" class="text-indigo-600 dark:text-indigo-400 hover:underline">${cveId}</a></td>
        <td class="py-3 px-3.5 font-mono whitespace-nowrap text-slate-600 dark:text-slate-300">${formatToIstDate(item.date_added)}</td>
        <td class="py-3 px-3.5 font-mono font-bold whitespace-nowrap">${scoreVal}</td>
        <td class="py-3 px-3.5 whitespace-nowrap"><span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${sevBadgeStyle}">${severity}</span></td>
        <td class="py-3 px-3.5 text-slate-600 dark:text-slate-300 leading-relaxed min-w-[260px]">${formatExpandableText(item.description, 140)}</td>
        <td class="py-3 px-3.5 font-semibold text-slate-800 dark:text-slate-200">${affected}</td>
        <td class="py-3 px-3.5 font-mono whitespace-nowrap">${epssText}</td>
        <td class="py-3 px-3.5 whitespace-nowrap font-semibold ${item.is_kev ? 'text-rose-600 dark:text-rose-400' : 'text-slate-400'}">${item.is_kev ? 'Yes (In KEV)' : 'No'}</td>
        <td class="py-3 px-3.5 whitespace-nowrap font-semibold ${item.has_nuclei ? 'text-sky-600 dark:text-sky-400' : 'text-slate-400'}">${item.has_nuclei ? 'Ready' : 'Not Ready'}</td>
        <td class="py-3 px-3.5 whitespace-nowrap font-semibold ${item.has_poc ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}">${item.has_poc ? 'Available' : 'Not Available'}</td>
      </tr>
    `;
  }).join('');
}

async function copyCveSearchTable() {
  if (!currentCveTableItems || currentCveTableItems.length === 0) {
    alert('No table data to copy. Generate a table first.');
    return;
  }

  const copyBtnText = document.getElementById('btn-copy-cve-table-text');
  const rowsHtml = currentCveTableItems.map(item => {
    const scoreVal = (item.cvss !== null && item.cvss !== undefined && !isNaN(parseFloat(item.cvss))) ? parseFloat(item.cvss).toFixed(1) : 'N/A';
    const severity = getCvssSeverity(item.cvss);
    const affected = item.product && item.product !== 'Unknown' ? `${item.vendor} - ${item.product}` : (item.vendor || 'Unknown');
    const epssText = (item.epss !== null && item.epss !== undefined && parseFloat(item.epss) > 0) ? `${(parseFloat(item.epss) * 100).toFixed(2)}%` : '-';

    return `
      <tr>
        <td style="border:1px solid #cbd5e1;padding:8px;font-family:monospace;font-weight:bold;"><a href="https://nvd.nist.gov/vuln/detail/${item.cve_id}">${item.cve_id}</a></td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${formatToIstDate(item.date_added)}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;font-weight:bold;">${scoreVal}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;font-weight:bold;">${severity}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${stripAndEscapeHtml(item.description)}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${affected}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${epssText}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${item.is_kev ? 'Yes' : 'No'}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${item.has_nuclei ? 'Ready' : 'Not Ready'}</td>
        <td style="border:1px solid #cbd5e1;padding:8px;">${item.has_poc ? 'Available' : 'Not Available'}</td>
      </tr>
    `;
  }).join('');

  const htmlContent = `
    <table style="border-collapse:collapse;width:100%;font-size:12px;">
      <thead>
        <tr style="background-color:#1e293b;color:#ffffff;text-align:left;">
          <th style="border:1px solid #cbd5e1;padding:8px;">Vulnerability (CVE ID)</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">Date Added</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">CVSS (v3.x) Score</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">Severity</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">Description</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">Affected Products</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">EPSS Score</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">CISA KEV</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">Nuclei Template</th>
          <th style="border:1px solid #cbd5e1;padding:8px;">PoC in GitHub</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>
  `;

  const mdRows = currentCveTableItems.map(i => {
    const scoreVal = (i.cvss !== null && i.cvss !== undefined && !isNaN(parseFloat(i.cvss))) ? parseFloat(i.cvss).toFixed(1) : 'N/A';
    const sev = getCvssSeverity(i.cvss);
    const aff = i.product && i.product !== 'Unknown' ? `${i.vendor} - ${i.product}` : (i.vendor || 'Unknown');
    const epss = (i.epss !== null && i.epss !== undefined && parseFloat(i.epss) > 0) ? `${(parseFloat(i.epss) * 100).toFixed(2)}%` : '-';
    return `| ${i.cve_id} | ${formatToIstDate(i.date_added)} | ${scoreVal} | ${sev} | ${stripAndEscapeHtml(i.description).replace(/\|/g, ' ')} | ${aff} | ${epss} | ${i.is_kev ? 'Yes' : 'No'} | ${i.has_nuclei ? 'Ready' : 'Not Ready'} | ${i.has_poc ? 'Available' : 'Not Available'} |`;
  }).join('\n');

  const plainContent = `| Vulnerability (CVE ID) | Date Added | CVSS (v3.x) Score | Severity | Description | Affected Products | EPSS Score | CISA KEV | Nuclei Template | PoC in GitHub |\n|---|---|---|---|---|---|---|---|---|---|\n${mdRows}`;

  try {
    if (window.ClipboardItem) {
      const item = new ClipboardItem({
        'text/html': new Blob([htmlContent], { type: 'text/html' }),
        'text/plain': new Blob([plainContent], { type: 'text/plain' })
      });
      await navigator.clipboard.write([item]);
    } else {
      await navigator.clipboard.writeText(plainContent);
    }
    if (copyBtnText) {
      copyBtnText.textContent = 'Copied!';
      setTimeout(() => { copyBtnText.textContent = 'Copy Table'; }, 2000);
    }
  } catch (_) {
    await navigator.clipboard.writeText(plainContent);
  }
}

initDashboard();
