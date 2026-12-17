using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.MetaDefender;
using Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.URLhaus;
using Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.VirusTotal;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck
{
    public class App
    {
        [JsonPropertyName("App")]
        public AppConfiguration Configuration { get; set; }
    }

    public class AppConfiguration
    {
        [JsonPropertyName("VirusTotal_URL")]
        public VirusTotalUrl VirusTotalUrl { get; set; }

        [JsonPropertyName("MetaDefender_URL")]
        public MetaDefenderURL MetaDefenderURL { get; set; }

        [JsonPropertyName("URLhaus_URL")]
        public URLhausURL URLhausURL { get; set; }
    }
}
