using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Threat_detector.DatamModel.ParsedData
{
    public class AllUrlSources
    {
        public ParsedVirusTotalUrlData _parsedVirusTotalUrlData = new ParsedVirusTotalUrlData();
        public ParsedMetaDefenderUrlData _parsedMetaDefenderUrlData = new ParsedMetaDefenderUrlData();
        public ParsedUrlhausUrlData _parsedUrlhausUrlData = new ParsedUrlhausUrlData();
    }
}
