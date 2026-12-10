<?php
declare(strict_types=1);
require __DIR__.'/MacPair.php';
use OpenBudget\MacPair\MacPair;
function ok(bool $v):void {if(!$v)throw new Exception("failed");}
function rejects(callable $f):void {try{$f();}catch(RuntimeException $e){ok($e->getMessage()==='pair_rejected');return;}throw new Exception("accepted invalid input");}
$db=new PDO('sqlite::memory:');
$m=new MacPair($db,random_bytes(32));
$binding=MacPair::enc(random_bytes(32)); $tx=MacPair::enc(random_bytes(32));
$k=openssl_pkey_new(['private_key_type'=>OPENSSL_KEYTYPE_EC,'curve_name'=>'prime256v1']);
$spki=MacPair::enc(base64_decode(preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s/','',openssl_pkey_get_details($k)['key'])));
foreach(['good','origin','badSignature','expired'] as $case) {
    ['id'=>$id,'code'=>$code]=$m->start($binding,$tx);
    if($case==='expired'){
        $db->exec('UPDATE mac_pair SET exp=0'); rejects(fn()=>$m->begin($code,$spki));continue;
    }
    $doc=$m->begin($code,$spki);
    rejects(fn()=>$m->begin($code,$spki));
    rejects(fn()=>$m->finish($id,MacPair::enc(random_bytes(64))));
    if($case==='badSignature')continue;
    ksort($doc);
    ok(openssl_sign("ob.mac.pair.v1\0".json_encode($doc,JSON_UNESCAPED_SLASHES),$sig,$k,OPENSSL_ALGO_SHA256));
    $pos=2;$raw='';
    for($i=0;$i<2;$i++){
        ok(ord($sig[$pos++])===2);$len=ord($sig[$pos++]);
        $raw.=str_pad(ltrim(substr($sig,$pos,$len),"\0"),32,"\0",STR_PAD_LEFT);$pos+=$len;
    }
    ok($m->finish($id,MacPair::enc($raw))['state']==='awaiting_passkey');
    rejects(fn()=>$m->finish($id,MacPair::enc($raw)));
    rejects(fn()=>$m->options($id,'other',['AQ']));
    $p=$m->options($id,$binding,['AQ']);
    rejects(fn()=>$m->options($id,$binding,['AQ']));
    $ch=$p['publicKey']['challenge'];
    $credential=['response'=>['clientDataJSON'=>MacPair::enc(json_encode(['challenge'=>$ch,'type'=>'webauthn.get',
        'origin'=>$case==='origin'?'https://example.invalid':MacPair::ORIGIN]))]];
    // Only the portal WebAuthn adapter is mocked.
    $run=fn()=>$m->verify($id,$binding,$credential,fn($c,$nonce,$hash,$b)=>$nonce===$ch && $hash===$tx && $b===$binding);
    if($case==='origin') rejects($run);else ok($run()['state']==='verified');
    rejects($run);
}
echo "Mac pairing PHP tests passed\n";
