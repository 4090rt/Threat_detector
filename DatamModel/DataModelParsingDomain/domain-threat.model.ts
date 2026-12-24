/**
 * Модель parsed-ответа VirusTotal для домена.
 * Сохраняет все поля, включая полный список движков из last_analysis_results.
 * Единственный файл модели для парсинга ответа VirusTotal.
 */

export type VtAnalysisCategory = 'harmless' | 'malicious' | 'suspicious' | 'undetected' | 'timeout';

/** Один антивирусный движок из last_analysis_results */
export interface VtEngineResult {
  engine_name: string;
  method: string;
  category: VtAnalysisCategory;
  result: string;
}

/** Статистика по движкам last_analysis_stats */
export interface VtLastAnalysisStats {
  malicious: number;
  suspicious: number;
  undetected: number;
  harmless: number;
  timeout: number;
  total: number;
}

/** DNS-запись из last_dns_records */
export interface VtDnsRecord {
  type: string;
  ttl: number;
  value: string;
  priority?: number;
  rname?: string;
  serial?: number;
  refresh?: number;
  retry?: number;
  expire?: number;
  minimum?: number;
}

/** Ранг популярности одного источника */
export interface VtPopularityRank {
  rank: number;
  timestamp: number;
}

/** popularity_ranks (динамические ключи) */
export interface VtPopularityRanks {
  Majestic?: VtPopularityRank;
  Statvoo?: VtPopularityRank;
  Alexa?: VtPopularityRank;
  'Cisco Umbrella'?: VtPopularityRank;
  Quantcast?: VtPopularityRank;
  'Cloudflare Radar'?: VtPopularityRank;
  [key: string]: VtPopularityRank | undefined;
}

/** Событие RDAP */
export interface VtRdapEvent {
  event_action: string;
  event_date: string;
  event_actor: string;
  links: any[];
}

/** Ссылка RDAP */
export interface VtRdapLink {
  href: string;
  rel: string;
  type: string;
  value: string;
  title: string;
  media: string;
  href_lang: string[];
}

/** Уведомление RDAP */
export interface VtRdapNotice {
  title: string;
  description: string[];
  links: VtRdapLink[];
  type: string;
}

/** Сервер имён RDAP */
export interface VtRdapNameserver {
  ldh_name: string;
  object_class_name: string;
  handle: string;
  unicode_name: string;
  events: any[];
  links: any[];
  notices: any[];
  status: string[];
  lang: string;
  port43: string;
  entities: any[];
  remarks: any[];
}

/** Одно значение vCard массива */
export interface VtRdapVcardValue {
  name: string;
  type: string;
  values: string[];
  parameters: Record<string, any>;
}

/** Сущность RDAP */
export interface VtRdapEntity {
  object_class_name: string;
  handle: string;
  vcard_array: VtRdapVcardValue[];
  roles: string[];
  events: VtRdapEvent[];
  public_ids: any[];
  entities: any[];
  remarks: any[];
  links: any[];
  as_event_actor: any[];
  status: string[];
  port43: string;
  networks: any[];
  autnums: any[];
  url: string;
  lang: string;
  rdap_conformance: string[];
}

/** Объект rdap */
export interface VtRdap {
  handle: string;
  ldh_name: string;
  events: VtRdapEvent[];
  links: VtRdapLink[];
  notices: VtRdapNotice[];
  nameservers: VtRdapNameserver[];
  rdap_conformance: string[];
  entities: VtRdapEntity[];
  object_class_name: string;
  status: string[];
  secure_dns: {
    delegation_signed: boolean;
    zone_signed: boolean;
    max_sig_life: number;
    ds_data: any[];
    key_data: any[];
  };
  public_ids: Array<{ type: string; identifier: string }>;
  unicode_name: string;
  punycode: string;
  type: string;
  port43: string;
  switch_name: string;
  lang: string;
  remarks: any[];
  nask0_state: string;
  variants: any[];
}

/** Итоговые голоса total_votes */
export interface VtTotalVotes {
  harmless: number;
  malicious: number;
}

/** Атрибуты домена attributes */
export interface VtDomainAttributes {
  last_modification_date: number;
  tld: string;
  last_update_date: number;
  last_dns_records: VtDnsRecord[];
  whois: string;
  last_analysis_results: Record<string, VtEngineResult>;
  popularity_ranks: VtPopularityRanks;
  last_analysis_stats: VtLastAnalysisStats;
  registrar: string;
  creation_date: number;
  categories: Record<string, string>;
  first_seen_date: number;
  reputation: number;
  tags: string[];
  whois_date: number;
  rdap: VtRdap;
  total_votes: VtTotalVotes;
  last_dns_records_date: number;
  expiration_date: number;
  last_analysis_date: number;
}

/** Корневой объект data из ответа VirusTotal */
export interface VtDomainData {
  id: string;
  type: string;
  links: {
    self: string;
  };
  attributes: VtDomainAttributes;
}

/** Сырой ответ VirusTotal */
export interface VirusTotalDomainResponse {
  data: VtDomainData;
}

/**
 * Унифицированная модель домена после парсинга VirusTotal.
 * Содержит все движки и основные поля для чека опасности.
 */
export interface ParsedDomainThreat {
  domain: string;
  source: 'virustotal';
  // Репутация и вердикт
  reputation: number;
  isThreat: boolean;
  threatType: string | null;
  score: number; // 0..100
  totalVotes: VtTotalVotes;
  // Статистика по движкам
  stats: VtLastAnalysisStats;
  // Все движки (полный список из last_analysis_results)
  engines: VtEngineResult[];
  // Только те, кто обнаружил угрозу / подозрение
  detections: VtEngineResult[];
  // Категории угроз из attributes.categories
  categories: Record<string, string>;
  tags: string[];
  // Даты (Unix секунды -> Date)
  lastAnalysisDate: Date | null;
  lastModificationDate: Date | null;
  firstSeenDate: Date | null;
  whoisDate: Date | null;
  creationDate: Date | null;
  expirationDate: Date | null;
  lastUpdateDate: Date | null;
  lastDnsRecordsDate: Date | null;
  // DNS и Whois
  tld: string | null;
  registrar: string | null;
  whois: string | null;
  lastDnsRecords: VtDnsRecord[];
  // Популярность
  popularityRanks: VtPopularityRanks;
  // RDAP
  rdap: VtRdap | null;
  // Ссылки
  referenceUrl: string;
  selfUrl: string | null;
  // Сырой ответ API (для отладки/аудита)
  raw: unknown;
}

/**
 * Парсит сырой JSON-ответ VirusTotal (поле data.attributes …) в ParsedDomainThreat.
 * Сохраняет все движки без сокращения.
 */
export function parseVirusTotalDomain(raw: unknown): ParsedDomainThreat {
  const response = raw as VirusTotalDomainResponse;
  const data = response?.data;
  if (!data || data.type !== 'domain') {
    throw new Error('VirusTotal: invalid domain response shape');
  }

  const attrs = data.attributes;
  const rawEngines = attrs.last_analysis_results || {};

  const engines: VtEngineResult[] = Object.entries(rawEngines).map(
    ([engineName, res]) => ({
      engine_name: res.engine_name || engineName,
      method: res.method || 'blacklist',
      category: res.category as VtAnalysisCategory,
      result: res.result || 'unrated',
    })
  );

  const detections = engines.filter(
    (e) => e.result === 'malicious' || e.category === 'malicious' || e.result === 'suspicious'
  );

  const stats = attrs.last_analysis_stats || {
    malicious: 0,
    suspicious: 0,
    undetected: 0,
    harmless: 0,
    timeout: 0,
  };
  const total =
    stats.malicious + stats.suspicious + stats.undetected + stats.harmless + stats.timeout;

  const isThreat = stats.malicious > 0 || stats.suspicious > 0;
  const score = total > 0 ? Math.round((stats.malicious / total) * 100) : 0;
  const threatType = detections.length > 0 ? 'malware' : null;

  const toDate = (unixSeconds: number | undefined): Date | null => {
    if (unixSeconds === undefined || unixSeconds === null) return null;
    return new Date(unixSeconds * 1000);
  };

  return {
    domain: data.id,
    source: 'virustotal',
    reputation: attrs.reputation ?? 0,
    isThreat,
    threatType,
    score,
    totalVotes: attrs.total_votes || { harmless: 0, malicious: 0 },
    stats: {
      ...stats,
      total,
    },
    engines,
    detections,
    categories: attrs.categories || {},
    tags: Array.isArray(attrs.tags) ? attrs.tags : [],
    lastAnalysisDate: toDate(attrs.last_analysis_date),
    lastModificationDate: toDate(attrs.last_modification_date),
    firstSeenDate: toDate(attrs.first_seen_date),
    whoisDate: toDate(attrs.whois_date),
    creationDate: toDate(attrs.creation_date),
    expirationDate: toDate(attrs.expiration_date),
    lastUpdateDate: toDate(attrs.last_update_date),
    lastDnsRecordsDate: toDate(attrs.last_dns_records_date),
    tld: attrs.tld ?? null,
    registrar: attrs.registrar ?? null,
    whois: attrs.whois ?? null,
    lastDnsRecords: Array.isArray(attrs.last_dns_records) ? attrs.last_dns_records : [],
    popularityRanks: attrs.popularity_ranks || {},
    rdap: attrs.rdap ?? null,
    referenceUrl: `https://www.virustotal.com/gui/domain/${data.id}`,
    selfUrl: data.links?.self ?? null,
    raw,
  };
}
