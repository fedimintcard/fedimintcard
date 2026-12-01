'use strict';

// Start with a dedicated, already-authenticated sender. The merchant obtains the
// full recipient ID directly from the holder's Fedi profile and gives the holder
// the challenge privately. Only a matching encrypted reply completes enrollment.
const fs=require('node:fs');
const path=require('node:path');
const {randomBytes}=require('node:crypto');
const {openClient,inspectRoom}=require('./matrix.cjs');
const {requireThat,identityFingerprint}=require('./transfer.cjs');
const {lock}=require('./server.cjs');

async function main(){
  process.umask(0o077);
  const dir=process.env.FEDI_PAYOUT_DIR, recipient=process.argv[2];
  requireThat(dir && path.isAbsolute(dir) && (fs.statSync(dir).mode & 0o077)===0,'private_directory_required');
  requireThat(/^@[^\s:]+:m1\.8fa\.in$/.test(recipient),'Use the full recipient ID from Fedi.');
  requireThat(!fs.existsSync(path.join(dir,'pairing.json')),'This identity already has a pairing.');
  const lease=lock(dir); process.once('exit',()=>lease.close());
  const {client,session}=openClient(dir);
  requireThat(session.user_id!==recipient,'sender_is_recipient');
  const challenge='Pair-'+randomBytes(16).toString('hex');
  const raw=new Map();
  client.on('room.encrypted_event',(r,e)=>{
    if(e.sender===recipient)raw.set(e.event_id,e.content?.sender_key);
    if(raw.size>512)raw.delete(raw.keys().next().value);
  });
  client.on('room.invite',async(r,e)=>{
    if(e.sender===recipient && e.content?.is_direct===true)
      try {await client.joinRoom(r);} catch {console.error('Could not join the private chat.');}
  });
  let verifying=false;
  client.on('room.decrypted_event',async(r,e)=>{
    if(verifying || e.sender!==recipient || e.content?.msgtype!=='m.text' ||
      e.content.body!==challenge || !raw.has(e.event_id))return;
    verifying=true;
    try{
      const pins=await inspectRoom(client,session.user_id,recipient,r);
      requireThat(pins[recipient].curve===raw.get(e.event_id) && pins[session.user_id].ed===client.crypto.clientDeviceEd25519,'device_changed');
      fs.writeFileSync(path.join(dir,'pairing.json'),JSON.stringify({room:r,recipient,pins}),{flag:'wx',mode:0o600});
      console.log('Paired recipient fingerprint',identityFingerprint(recipient,pins[recipient]));
      process.exit(0);
    }catch{console.error('The private room or device check failed.');}
    finally{verifying=false;}
  });
  await client.start();
  console.log('From the intended Fedi recipient, send the following text in a private chat to',session.user_id);
  console.log(challenge);
}
main().catch(()=>{console.error('Pairing could not start. Check the recipient ID, dedicated account and private directory.');process.exit(1);});
