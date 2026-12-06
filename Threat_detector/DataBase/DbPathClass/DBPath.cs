using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Threat_detector.DataBase.DbPathClass
{
   public class DBPath
    {
        public string MethodPath()
        {
            string projectDirectory = System.IO.Directory.GetCurrentDirectory();
            string dbPath = System.IO.Path.Combine(projectDirectory, "DataBase.db");
            return dbPath;
        }
    }
}
