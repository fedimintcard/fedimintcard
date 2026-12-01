'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { Delivery, openClient, read } = require('./matrix.cjs');
const { Outbox, Refusal, requireThat, validBearer } = require('./transfer.cjs');

const maxBody = 300 * 1024;

async function readBody(req) {
  requireThat(req.headers['content-type']?.split(';')[0]==='application/json','json_required',415);
  let size=0;
  const chunks=[];
  for await(const chunk of req){
    size+=chunk.length;
    requireThat(size<=maxBody,'too_large',413);
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new Refusal('invalid_json',400); }
}

function lock(dir) {
  // An OS-backed SQLite lock survives a slow request and releases automatically
  // when the process dies. The outbox uses a different connection and database.
  const db=new DatabaseSync(path.join(dir,'process-lock.sqlite'));
  db.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE');
  return db;
}

async function main() {
  process.umask(0o077);
  const dir=process.env.FEDI_PAYOUT_DIR;
  requireThat(dir && path.isAbsolute(dir) && (fs.statSync(dir).mode & 0o077)===0,'private_directory_required');
  const lease=lock(dir);
  process.once('exit',()=>lease.close());
  const secret=fs.readFileSync(path.join(dir,'bearer-token'),'utf8').trim();
  requireThat(/^[a-f0-9]{64}$/.test(secret),'invalid_local_token');
  const {client,session}=openClient(dir);
  const account=await client.getWhoAmI();
  requireThat(account.user_id===session.user_id && account.device_id===session.device_id,'sender_session_changed');
  const delivery=new Delivery(client,session.user_id,read(dir,'pairing.json'),new Outbox(path.join(dir,'outbox.sqlite')));
  await client.start();
  const port=Number(process.env.FEDI_PAYOUT_PORT || 35981);
  requireThat(Number.isInteger(port) && port>=1024 && port<=65535,'invalid_port');
  let busy=false;
  const server=http.createServer(async(req,res)=>{
    const answer=(status,data)=>{
      res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});
      res.end(JSON.stringify(data));
    };
    try {
      requireThat(validBearer(req.headers.authorization,secret),'unauthorized',401);
      if(req.method==='GET' && req.url==='/v1/recipient')return answer(200,await delivery.verify());
      const target=/^\/v1\/transfers\/([a-zA-Z0-9_-]{1,96})$/.exec(req.url);
      requireThat(req.method==='PUT' && target,'unknown_route',404);
      const input=await readBody(req);
      requireThat(!busy,'delivery_busy',503);
      busy=true;
      try {answer(200,await delivery.deliver(target[1],input));}
      finally {busy=false;}
    } catch(error) {
      // Raw upstream errors can contain Matrix access tokens or payment content.
      answer(error instanceof Refusal ? error.status : 503,
        {error:error instanceof Refusal ? error.message : 'delivery_unavailable'});
    }
  });
  server.headersTimeout=10000;
  server.requestTimeout=15000;
  server.listen(port,'127.0.0.1',()=>console.log('Fedi payout companion listening on loopback.'));
}

if(require.main===module) main().catch(()=>{console.error('Fedi payout companion could not start. Check its private configuration and single-instance lock.');process.exit(1);});
module.exports={lock};
