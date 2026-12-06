using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.URLhaus
{
    public class URLhausDomain
    {
        [JsonPropertyName("domain")]
        public string Url { get; set; }

        [JsonPropertyName("Auth_Key")]
        public string AuthKey { get; set; } = string.Empty;
    }
}
