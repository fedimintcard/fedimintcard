'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { MatrixClient, SimpleFsStorageProvider, RustSdkCryptoStorageProvider,
  LogService, EncryptedRoomEvent } = require('@vector-im/matrix-bot-sdk');
const { StoreType } = require('@matrix-org/matrix-sdk-crypto-nodejs');
const { checkKeyDelivery, identityFingerprint, requireThat, validateTransfer, reply } = require('./transfer.cjs');

const server = 'https://m1.8fa.in';
const segment = encodeURIComponent;
const read = (dir, name) => JSON.parse(fs.readFileSync(path.join(dir,name),'utf8'));

function openClient(dir) {
  const session = read(dir,'sender-session.json');
  LogService.setLogger({ trace(){}, debug(){}, info(){}, warn(){}, error(){} });
  const client = new MatrixClient(server, session.access_token,
    new SimpleFsStorageProvider(path.join(dir,'sync.json')),
    new RustSdkCryptoStorageProvider(path.join(dir,'olm'), StoreType.Sqlite));
  // A restored or migrated database must retain the already-paired device.
  // Check key uploads before the crypto engine can advertise a replacement.
  const pairingPath = path.join(dir, 'pairing.json');
  if (fs.existsSync(pairingPath)) {
    const pin = read(dir, 'pairing.json').pins[session.user_id];
    requireThat(pin && pin.device === session.device_id, 'sender_session_changed');
    guardDeviceUploads(client, session.user_id, pin);
  }
  client.persistTokenAfterSync = true;
  return {client, session};
}

function guardDeviceUploads(client, sender, pin) {
  const request = client.doRequest.bind(client);
  client.doRequest = (method, route, query, body, ...rest) => {
    if (method === 'POST' && route.endsWith('/keys/upload') && body?.device_keys) {
      const device = body.device_keys;
      requireThat(device.user_id === sender && device.device_id === pin.device &&
        device.keys?.['ed25519:' + pin.device] === pin.ed &&
        device.keys?.['curve25519:' + pin.device] === pin.curve, 'sender_keys_changed');
    }
    return request(method, route, query, body, ...rest);
  };
}

async function inspectRoom(client, sender, recipient, room) {
  const events = await client.getRoomState(room);
  const members = events.filter(e=>e.type==='m.room.member' && ['join','invite','knock'].includes(e.content.membership));
  requireThat(members.length===2 && [sender,recipient].every(user=>members.some(
    e=>e.state_key===user && e.content.membership==='join')), 'room_members_changed');
  const state = type => events.find(e=>e.type === type && e.state_key === '')?.content;
  requireThat(state('m.room.encryption')?.algorithm==='m.megolm.v1.aes-sha2' &&
    state('m.room.join_rules')?.join_rule==='invite', 'private_encrypted_room_required');
  const query=await client.doRequest('POST','/_matrix/client/v3/keys/query',null,
    {device_keys:{[sender]:[],[recipient]:[]}});
  requireThat(!Object.keys(query.failures || {}).length,'key_lookup_incomplete',503);
  const pins={};
  for (const user of [sender,recipient]) {
    const devices=Object.entries(query.device_keys?.[user] || {});
    requireThat(devices.length===1,'single_paired_device_required');
    const [device,key]=devices[0];
    const ed=key.keys?.['ed25519:'+device], curve=key.keys?.['curve25519:'+device];
    requireThat(key.device_id===device && key.user_id===user && typeof ed==='string' && typeof curve==='string','invalid_device_key');
    pins[user]={device,ed,curve};
  }
  return pins;
}

class Delivery {
  constructor(client, sender, pairing, outbox) {
    this.client=client; this.sender=sender; this.pairing=pairing; this.outbox=outbox;
    const {recipient,room,pins}=pairing;
    requireThat(sender!==recipient && pins[sender] && pins[recipient], 'invalid_pairing');
    this.binding={recipient_id:recipient, room_id:room,
      recipient_fingerprint:identityFingerprint(recipient,pins[recipient])};
    const send=client.sendToDevices.bind(client);
    client.sendToDevices=async(type,messages)=>{
      checkKeyDelivery(type,messages,pins);
      return send(type,messages);
    };
    const rawKeys=new Map();
    client.on('room.encrypted_event',(r,event)=>{
      if(r!==room)return;
      rawKeys.set(event.event_id,event.content?.sender_key);
      if(rawKeys.size>512)rawKeys.delete(rawKeys.keys().next().value);
    });
    client.on('room.decrypted_event',(r,event)=>{
      if(r===room && rawKeys.get(event.event_id)===pins[recipient].curve)
        this.outbox.acceptReceipt(event,sender,this.binding);
      rawKeys.delete(event.event_id);
    });
  }

  async verify() {
    const {recipient,room,pins}=this.pairing;
    const actual=await inspectRoom(this.client,this.sender,recipient,room);
    for(const user of [this.sender,recipient])
      requireThat(identityFingerprint(user,pins[user])===identityFingerprint(user,actual[user]),'paired_device_changed');
    requireThat(this.client.crypto.clientDeviceEd25519===pins[this.sender].ed,'sender_keys_changed');
    return {...this.binding,verified:true};
  }

  // Reconcile encrypted receipts from room history if a sync token advanced while
  // decryption was unavailable. Pending payouts keep their durable pagination cursor.
  async recoverReceipt(row) {
    const {room,recipient,pins}=this.pairing;
    const query={dir:'b',limit:96};
    if(row.history_cursor)query.from=row.history_cursor;
    const page=await this.client.doRequest('GET','/_matrix/client/v3/rooms/'+segment(room)+'/messages',query);
    for(const raw of page.chunk || []) {
      if(raw.type!=='m.room.encrypted' || raw.sender!==recipient || raw.content?.sender_key!==pins[recipient].curve)continue;
      let event;
      try {event=(await this.client.crypto.decryptRoomEvent(new EncryptedRoomEvent(raw),room)).raw;}
      catch {continue;}
      this.outbox.acceptReceipt(event,this.sender,this.binding);
    }
    this.outbox.db.prepare('UPDATE transfers SET history_cursor=? WHERE id=? AND receipt IS NULL')
      .run(page.chunk?.length && page.end!==row.history_cursor ? page.end || null : null,row.id);
  }

  // Caller serializes requests. Reservation, envelope and event are three durable
  // checkpoints; a repeated Matrix PUT uses the original ciphertext and transaction ID.
  async deliver(id,input) {
    const digest=validateTransfer(id,input,this.binding);
    let row=this.outbox.get(id);
    if(row && row.digest===digest && row.receipt)return reply(row);
    await this.verify();
    row=this.outbox.reserve(id,digest,input);
    if(!row.envelope) {
      const content={msgtype:'xyz.fedi.payment',status:'pushed',paymentId:row.payment,
        body:'Sent a payment. Open Fedi to receive it.',senderOperationId:row.op,
        senderId:this.sender,recipientId:this.binding.recipient_id,amount:row.amount,
        ecash:input.ecash,federationId:row.federation};
      const cipher=await this.client.crypto.encryptRoomEvent(this.binding.room_id,'m.room.message',content);
      requireThat(cipher.algorithm==='m.megolm.v1.aes-sha2','encrypted_payload_required');
      this.outbox.db.prepare('UPDATE transfers SET envelope=? WHERE id=?').run(JSON.stringify(cipher),id);
      row=this.outbox.get(id);
    }
    if(!row.event) {
      const result=await this.client.doRequest('PUT','/_matrix/client/v3/rooms/'+
        segment(this.binding.room_id)+'/send/m.room.encrypted/'+row.payment,null,JSON.parse(row.envelope));
      requireThat(typeof result.event_id==='string' && result.event_id.startsWith('$'),'delivery_unconfirmed',503);
      this.outbox.db.prepare('UPDATE transfers SET event=? WHERE id=?').run(result.event_id,id);
    }
    row=this.outbox.get(id);
    if(!row.receipt)await this.recoverReceipt(row);
    return reply(this.outbox.get(id));
  }
}

module.exports={ Delivery, guardDeviceUploads, inspectRoom, openClient, read };
