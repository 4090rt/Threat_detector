using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatamModel.DataModelJson
{
    public class VirusTotalAuthKey
    {
        [JsonPropertyName("Auth_Key")]
        public string auth { get; set; }
    }
}
