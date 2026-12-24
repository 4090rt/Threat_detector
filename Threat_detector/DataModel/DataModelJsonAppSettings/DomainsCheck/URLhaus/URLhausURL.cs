using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.URLhaus
{
    public class URLhausURL
    {
        [JsonPropertyName("URLhaus_URL")]
        public URLhausUrlCheckedDomain CheckedDomain { get; set; }

        [JsonPropertyName("URLhaus_Url_CheckURL")]
        public URLhausUrlCheck CheckUrl { get; set; } = new();

        [JsonPropertyName("URLhaus_Url_CheckPayload")]
        public URLhausUrlCheckPayload CheckPayload { get; set; } = new();
    }
}
