using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.VirusTotal
{
    public class VirusTotalUrl
    {
        [JsonPropertyName("VirusTotal_URL")]
        public VirusTotalUrlCheckedDomain CheckedDomain { get; set; }

        [JsonPropertyName("VirusTotal_Url_CheckURL")]
        public VirusTotalUrlCheck CheckUrl { get; set; } = new();
    }
}
