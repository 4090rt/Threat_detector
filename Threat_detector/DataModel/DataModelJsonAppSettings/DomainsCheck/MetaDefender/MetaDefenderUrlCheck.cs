using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.MetaDefender
{
    /// <summary>
    /// Секция MetaDefender_Url_CheckMetaDefender из appSettings.json — настройки проверки URL.
    /// Аналог MetaDefenderDomain, но поле в JSON называется "url" вместо "domain".
    /// </summary>
    public class MetaDefenderUrlCheck
    {
        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("Auth_Key")]
        public string AuthKey { get; set; } = string.Empty;
    }
}
