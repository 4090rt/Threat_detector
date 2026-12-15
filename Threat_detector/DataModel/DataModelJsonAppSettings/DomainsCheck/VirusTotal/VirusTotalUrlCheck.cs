using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.VirusTotal
{
    /// <summary>
    /// Секция VirusTotal_Url_CheckURL из appSettings.json — настройки проверки URL.
    /// Аналог VirusTotalDomain, но поле в JSON называется "url" вместо "domain".
    /// </summary>
    public class VirusTotalUrlCheck
    {
        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("Auth_Key")]
        public string AuthKey { get; set; } = string.Empty;
    }
}
