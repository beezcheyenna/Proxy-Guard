assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local mime=require('mime')
package.loaded.nixio={const={ENOENT=2},bin={b64encode=mime.b64}}
package.loaded['nixio.fs']={lstat=function()return nil,2 end}
