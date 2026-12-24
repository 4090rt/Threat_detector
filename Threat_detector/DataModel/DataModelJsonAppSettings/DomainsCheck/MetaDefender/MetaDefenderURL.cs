using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.MetaDefender
{
    public class MetaDefenderURL
    {
        [JsonPropertyName("MetaDefender_URL")]
        public MetaDefenderUrlChekedDomain CheckedDomain { get; set; }

        [JsonPropertyName("MetaDefender_Url_CheckMetaDefender")]
        public MetaDefenderUrlCheck CheckUrl { get; set; } = new();

        [JsonPropertyName("MetaDefender_Url_CheckFile")]
        public MetaDefenderUrlCheckFile CheckFile { get; set; } = new();
    }
}
