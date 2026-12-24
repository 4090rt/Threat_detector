using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.MetaDefender
{
    /// <summary>
    /// Секция MetaDefender_Url_CheckFile из appSettings.json — настройки проверки файла.
    /// Поле в JSON называется "file".
    /// </summary>
    public class MetaDefenderUrlCheckFile
    {
        [JsonPropertyName("file")]
        public string File { get; set; } = string.Empty;

        [JsonPropertyName("Auth_Key")]
        public string AuthKey { get; set; } = string.Empty;
    }
}
