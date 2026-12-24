using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Threat_detector.DatamModel.ParsedData
{
    public class AllFileSources
    {
        public ParsedVirusTotalFileData _parsedVirusTotalFileData = new ParsedVirusTotalFileData();
        public ParsedMetaDefenderFileData _parsedMetaDefenderFileData = new ParsedMetaDefenderFileData();
        public ParsedUrlhausFileData _parsedUrlhausFileData = new ParsedUrlhausFileData();
    }
}
