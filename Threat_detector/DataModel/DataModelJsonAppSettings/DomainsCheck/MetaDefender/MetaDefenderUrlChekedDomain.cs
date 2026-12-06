using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.MetaDefender
{
    public class MetaDefenderUrlChekedDomain
    {
        [JsonPropertyName("MetaDefender_Url_CheckedDomain")]
        public MetaDefenderDomain Domain { get; set; }
    }
}
