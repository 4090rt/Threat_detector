using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.URLhaus
{
    /// <summary>
    /// Секция URLhaus_Url_CheckPayload из appSettings.json — настройки проверки файла (полезной нагрузки).
    /// Поле в JSON называется "payload".
    /// </summary>
    public class URLhausUrlCheckPayload
    {
        [JsonPropertyName("payload")]
        public string Payload { get; set; } = string.Empty;

        [JsonPropertyName("Auth_Key")]
        public string AuthKey { get; set; } = string.Empty;
    }
}
