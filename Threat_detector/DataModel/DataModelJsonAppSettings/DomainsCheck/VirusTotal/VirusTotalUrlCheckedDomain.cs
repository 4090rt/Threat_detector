using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.VirusTotal
{
    public class VirusTotalUrlCheckedDomain
    {
        [JsonPropertyName("VirusTotal_Url_CheckedDomain")]
        public VirusTotalDomain Domain { get; set; }
    }
}
