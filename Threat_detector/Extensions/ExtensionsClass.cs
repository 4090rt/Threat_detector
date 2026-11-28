using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector;
using Threat_detector.Extensions;

namespace Threat_detector.Extensions
{
    public static class ExtensionsClass
    {
        public static Microsoft.Extensions.Logging.LogLevel ParseLogLevel(this string Loglevelstring)
        {
            return Loglevelstring?.ToLower() switch
            {
                "trace" => Microsoft.Extensions.Logging.LogLevel.Trace,
                "debug" => Microsoft.Extensions.Logging.LogLevel.Debug,
                "information" => Microsoft.Extensions.Logging.LogLevel.Information,
                "warning" => Microsoft.Extensions.Logging.LogLevel.Warning,
                "error" => Microsoft.Extensions.Logging.LogLevel.Error,
                "critical" => Microsoft.Extensions.Logging.LogLevel.Critical,
                "none" => Microsoft.Extensions.Logging.LogLevel.None,
                _ => Microsoft.Extensions.Logging.LogLevel.Information
            };
        }

        public static string FormatedString(this string string_to_formated)
        {
            return string_to_formated.ToLower().Trim();
        }
    }
}
