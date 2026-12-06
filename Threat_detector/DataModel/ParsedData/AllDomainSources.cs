using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Threat_detector.DatamModel.ParsedData
{
    public class AllDomainSources
    {
        public ParsedDomainData _arsedDomainData = new ParsedDomainData();
        public ParsedMetaDefenderData _arsedMetaDefenderData = new ParsedMetaDefenderData();
        public ParsedUrlhausData _arsedUrlhausData = new ParsedUrlhausData();
    }
}
