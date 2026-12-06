using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Threat_detector.DatamModel.DataModelJson;

namespace Threat_detector.DatammModel.DataModelJson
{
    public class VirusTotalUrlCheckedDomain
    {
        [JsonPropertyName("VirsuTotal_Url_CheckedDomain")]
        public VirusTotalDomain Domain { get; set; }
        [JsonPropertyName("VirsuTotal_Url_CheckedDomain")]
        public VirusTotalAuthKey AuthKey { get; set; }
    }
}
