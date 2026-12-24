/**
 * Модель parsed-ответа MetaDefender для домена.
 * Плоская (флатенная) модель: все важные поля вынесены на верхний уровень,
 * вложенность whois и sources сокращена до удобного для БД и отчёта вида.
 */

export type MetaDefenderStatus = 0 | 1 | 2 | 3 | 4 | 5;

/** Один источник из lookup_results.sources (упрощённый) */
export interface MetaDefenderSource {
  provider: string;
  assessment: string;
  category?: string;
  detect_time: string;
  update_time: string;
  status: MetaDefenderStatus;
}

/** Плоская модель домена после парсинга MetaDefender */
export interface ParsedMetaDefenderDomain {
  domain: string;
  source: 'metadefender';

  // Временные метки проверки
  startTime: Date | null;

  // Статистика детекций
  detectedBy: number;           // сколько источников нашли угрозу
  totalSources: number;         // всего источников в ответе
  isThreat: boolean;
  threatType: string | null;
  score: number;                // 0..100, доля источников с угрозой

  // Все источники (упрощённые)
  sources: MetaDefenderSource[];

  // Только источники, которые обнаружили угрозу / подозрение
  threatSources: MetaDefenderSource[];

  // Whois (плоский, все поля на верхнем уровне)
  whoisDomain: string | null;
  whoisCreateDate: string | null;
  whoisExpireDate: string | null;
  whoisUpdateDate: string | null;
  whoisRegistrar: string | null;
  whoisNameServers: string | null;
  whoisRegistrantOrg: string | null;
  whoisRegistrantName: string | null;
  whoisRegistrantCountry: string | null;
  whoisRegistrantEmail: string | null;
  whoisRegistrantPhone: string | null;
  whoisContactEmail: string | null;

  // Ссылка на отчёт
  referenceUrl: string;

  // Сырой ответ API (для отладки/аудита)
  raw: unknown;
}

/**
 * Парсит сырой JSON-ответ MetaDefender в ParsedMetaDefenderDomain.
 * Разворачивает whois и sources в плоскую структуру.
 */
export function parseMetaDefenderDomain(raw: unknown): ParsedMetaDefenderDomain {
  const data = raw as any;
  if (!data || !data.address) {
    throw new Error('MetaDefender: invalid response shape, missing address');
  }

  const lookup = data.lookup_results || {};
  const rawSources = Array.isArray(lookup.sources) ? lookup.sources : [];

  const sources: MetaDefenderSource[] = rawSources.map((s: any) => ({
    provider: s.provider || '',
    assessment: s.assessment || '',
    category: s.category ?? undefined,
    detect_time: s.detect_time || '',
    update_time: s.update_time || '',
    status: s.status ?? 0,
  }));

  const detectedBy = lookup.detected_by ?? 0;
  const totalSources = sources.length;
  const threatSources = sources.filter(
    (s) =>
      s.assessment.toLowerCase() === 'malicious' ||
      s.assessment.toLowerCase() === 'suspicious' ||
      s.status !== 0
  );

  const isThreat = detectedBy > 0 || threatSources.length > 0;
  const threatType = isThreat ? 'malware' : null;
  const score = totalSources > 0 ? Math.round((detectedBy / totalSources) * 100) : 0;

  const whois = data.whois || {};
  const domain = data.address;

  return {
    domain,
    source: 'metadefender',
    startTime: lookup.start_time ? new Date(lookup.start_time) : null,
    detectedBy,
    totalSources,
    isThreat,
    threatType,
    score,
    sources,
    threatSources,
    // Плоский whois
    whoisDomain: whois.domain_name ?? null,
    whoisCreateDate: whois.create_date ?? null,
    whoisExpireDate: whois.expire_date ?? null,
    whoisUpdateDate: whois.audit_update_date ?? whois.reg_update_date ?? null,
    whoisRegistrar: whois.registrar_name ?? null,
    whoisNameServers: whois.name_servers ?? null,
    whoisRegistrantOrg: whois.registrant_organization ?? null,
    whoisRegistrantName: whois.registrant_name ?? null,
    whoisRegistrantCountry: whois.registrant_country ?? null,
    whoisRegistrantEmail: whois.registrant_email ?? null,
    whoisRegistrantPhone: whois.registrant_phone ?? null,
    whoisContactEmail: whois.contact_email ?? null,
    referenceUrl: `https://www.metadefender.com/insights/domain/${domain}`,
    raw,
  };
}
