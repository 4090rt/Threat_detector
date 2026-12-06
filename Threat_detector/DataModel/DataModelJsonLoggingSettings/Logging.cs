using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonLoggingSettings
{
    public class Logging
    {
        [JsonPropertyName("Logging")]
        public LogLevel LogLevel { get; set; }
    }
}
