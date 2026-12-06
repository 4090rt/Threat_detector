using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJson
{
    public class VirusTotalDomain
    {
        [JsonPropertyName("domain")]
        public string Url { get; set; }
    }
}
