<?php
declare(strict_types=1);
namespace OpenBudget\MacPair;

use PDO;
use RuntimeException;

/**
 * Demo-only service. Mount behind the portal's authenticated routes, CSRF,
 * rate limiting, feature flag and test-account ACL. No vote authority.
 * $binding is a server HMAC over the account, session and immutable action.
 * $tx is the base64url transaction hash from the portal. No client values.
 */
final class MacPair {
    const ORIGIN = 'https://demo.openbudget.uz';
    const LABEL = 'ob.mac.pair.v1';
    private const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    public function __construct(private PDO $db, private string $secret) {
        if (strlen($secret)<32 || $db->getAttribute(PDO::ATTR_DRIVER_NAME)!=='sqlite') throw new RuntimeException('configuration');
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $db->exec('PRAGMA busy_timeout=3000');
        $db->exec('CREATE TABLE IF NOT EXISTS mac_pair (id TEXT PRIMARY KEY, code TEXT UNIQUE, binding TEXT NOT NULL,
          tx TEXT NOT NULL, exp INTEGER NOT NULL, state TEXT NOT NULL, doc TEXT, spki TEXT, challenge TEXT)');
    }
    public static function status(): array {
        return ['protocol'=>self::LABEL,'origin'=>self::ORIGIN,'enabled'=>true];
    }
    public static function enc(string $s): string { return rtrim(strtr(base64_encode($s),'+/','-_'),'='); }
    private static function check(bool $ok): void { if (!$ok) throw new RuntimeException('pair_rejected'); }
    private static function raw(string $s, int $n): string {
        self::check(strlen($s)===intdiv(8*$n+5,6));
        $v=base64_decode(strtr($s,'-_','+/'),true);
        self::check($v!==false && strlen($v)===$n && self::enc($v)===$s);
        return $v;
    }
    private function query(string $sql,array $args): \PDOStatement {
        $q=$this->db->prepare($sql); $q->execute($args); return $q;
    }
    private function row(string $field,string $value,string $state): array {
        $r=$this->query("SELECT * FROM mac_pair WHERE $field=? AND state=? AND exp>?",[$value,$state,time()])->fetch(PDO::FETCH_ASSOC);
        self::check(is_array($r)); return $r;
    }
    private function change(array $r,string $set,array $args): void {
        $q=$this->query("UPDATE mac_pair SET $set WHERE id=? AND state=? AND exp>?",[...$args,$r['id'],$r['state'],time()]);
        self::check($q->rowCount()===1);
    }
    public function start(string $binding,string $tx): array {
        self::raw($binding,32); self::raw($tx,32);
        $this->query('DELETE FROM mac_pair WHERE exp<=?',[time()]);
        $code=''; for($i=0;$i<12;$i++) $code.=self::ALPHABET[random_int(0,31)];
        $id=self::enc(random_bytes(16));
        $this->query("INSERT INTO mac_pair(id,code,binding,tx,exp,state) VALUES(?,?,?,?,?,'created')",
            [$id,hash_hmac('sha256',$code,$this->secret),$binding,$tx,time()+120]);
        return compact('id','code','tx');
    }
    public function begin(string $code,string $spki): array {
        self::check(strlen($code)===12 && strspn($code,self::ALPHABET)===12);
        $der=self::raw($spki,91);
        self::check(str_starts_with($der,hex2bin('3059301306072a8648ce3d020106082a8648ce3d03010703420004')));
        $pem="-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($der),64,"\n")."-----END PUBLIC KEY-----\n";
        $pub=openssl_pkey_get_public($pem);
        self::check($pub!==false && (openssl_pkey_get_details($pub)['ec']['curve_name']??'')==='prime256v1');
        $r=$this->row('code',hash_hmac('sha256',$code,$this->secret),'created');
        $doc=['exp'=>(int)$r['exp'],'id'=>$r['id'],'key'=>hash('sha256',$der),'nonce'=>self::enc(random_bytes(32)),
          'origin'=>self::ORIGIN,'purpose'=>'web_pair','tx'=>$r['tx']];
        $this->change($r,"state='challenged',code=NULL,doc=?,spki=?",[json_encode($doc,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),$pem]);
        return $doc;
    }
    private static function integer(string $v): string {
        $v=ltrim($v,"\0"); self::check($v!=='');
        if (ord($v[0])>=128) $v="\0".$v;
        return "\x02".chr(strlen($v)).$v;
    }
    public function finish(string $id,string $sig): array {
        self::raw($id,16); $raw=self::raw($sig,64);
        $r=$this->row('id',$id,'challenged');
        $rs=self::integer(substr($raw,0,32)).self::integer(substr($raw,32));
        self::check(openssl_verify(self::LABEL."\0".$r['doc'],"\x30".chr(strlen($rs)).$rs,$r['spki'],OPENSSL_ALGO_SHA256)===1);
        $this->change($r,"state='awaiting_passkey',spki=NULL,doc=NULL",[]);
        return ['id'=>$id,'state'=>'awaiting_passkey'];
    }
    public function options(string $id,string $binding,array $credentialIds): array {
        $r=$this->row('id',$id,'awaiting_passkey');
        self::check(hash_equals($r['binding'],$binding) && count($credentialIds)>0);
        $challenge=self::enc(random_bytes(32));
        $this->change($r,"state='verifying',challenge=?",[hash('sha256',$challenge)]);
        return ['id'=>$id,'tx'=>$r['tx'],'publicKey'=>['rpId'=>'demo.openbudget.uz','userVerification'=>'required',
           'challenge'=>$challenge,'allowCredentials'=>array_map(fn($v)=>['type'=>'public-key','id'=>$v],array_values($credentialIds))]];
    }
    /** Verify with the portal WebAuthn library. Consume before calling verifier, including failed attempts.
     * Callback must check RP, origin, UV, account, counters, credential revocation and current action.
     * Its result is never a login session or a vote. */
    public function verify(string $id,string $binding,array $credential,callable $verifyPasskey): array {
        $r=$this->row('id',$id,'verifying');
        self::check(hash_equals($r['binding'],$binding));
        $this->change($r,"state='spent',challenge=NULL",[]);
        $encoded=$credential['response']['clientDataJSON']??'';
        self::check(is_string($encoded) && strlen($encoded)<8192);
        $client=json_decode(base64_decode(strtr($encoded,'-_','+/'),true)?:'{}',true,16,JSON_THROW_ON_ERROR);
        $challenge=$client['challenge']??'';
        self::check(($client['type']??'')==='webauthn.get' && ($client['origin']??'')===self::ORIGIN &&
            ($client['crossOrigin']??false)===false && is_string($challenge) && hash_equals($r['challenge'],hash('sha256',$challenge)));
        self::check($verifyPasskey($credential,$challenge,$r['tx'],$binding)===true && time()<(int)$r['exp']);
        return ['id'=>$id,'state'=>'verified'];
    }
}
