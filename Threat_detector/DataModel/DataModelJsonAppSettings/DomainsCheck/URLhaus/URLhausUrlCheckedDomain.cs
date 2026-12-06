using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Threat_detector.DatammModel.DataModelJsonAppSettings.DomainsCheck.URLhaus
{
    public class URLhausUrlCheckedDomain
    {
        [JsonPropertyName("URLhaus_Url_CheckDomain")]
        public URLhausDomain Domain { get; set; }
    }
}
