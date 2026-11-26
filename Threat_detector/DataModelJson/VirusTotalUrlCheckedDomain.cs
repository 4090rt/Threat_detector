using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DataModelJson
{
    public class VirusTotalUrlCheckedDomain
    {
        [JsonPropertyName("domain")]
        public string Domain { get; set; }
    }
}
