using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Threat_detector.DatamModel.DbTablesDataModel.Generals
{
    public struct DomainData
    {
        public string? DomainName { get; set; }
        public string? DateATC { get; set; }
        public long? VirusTotalID { get; set; }
        public long? MetaDefenderID { get; set; }
        public long? URLHausID { get; set; }
    }
}
