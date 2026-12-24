# Diagnosi in sola lettura di una TV VIDAA. Uso: ruby tv-check.rb [IP_DELLA_TV]
# 1) cerca la TV sulla rete locale; 2) offre alla TV una pagina di diagnosi.
# Non fa login, non invia comandi alla TV e non manda nulla su Internet.
# Compatibile con Ruby 2.6 (macOS Monterey); solo libreria standard.
require 'socket'
require 'json'
require 'ipaddr'
require 'time'
require 'timeout'

Encoding.default_external = Encoding::UTF_8
$stdout.sync = true
HTTP_PORT = (ENV['TVCHECK_PORT'] || 8080).to_i
REPORT = File.join(__dir__, 'tv-check-report.txt')
PORTS = {
  22 => 'SSH', 23 => 'Telnet', 80 => 'HTTP', 443 => 'HTTPS', 554 => 'RTSP',
  1883 => 'MQTT', 5555 => 'ADB', 7000 => 'AirPlay', 8008 => 'Cast', 8009 => 'Cast',
  8080 => 'HTTP', 8443 => 'HTTPS', 9222 => 'debug browser', 10001 => 'MQTT websocket',
  36669 => 'telecomando VIDAA (MQTT)', 38400 => 'DLNA', 56789 => 'DIAL'
}.freeze

def redact(text)
  text.to_s.gsub(/\b(?:\h{2}[:-]){5}\h{2}\b/, '[MAC]')
      .gsub(/uuid:[\w-]+/i, 'uuid:[ID]')
      .gsub(%r{<(serialNumber|UDN)>.*?</\1>}mi, '<\1>[ID]</\1>')
      .gsub(/\b\h{8}-\h{4}-\h{4}-\h{4}-\h{12}\b/, '[ID]')
end

def open_port?(ip, port, wait = 0.8)
  Socket.tcp(ip, port, connect_timeout: wait) { true }
rescue SystemCallError, SocketError
  false
end

# Risposte SSDP: { ip => [intestazioni] }
def ssdp(local_ip)
  found = Hash.new { |h, k| h[k] = [] }
  sock = UDPSocket.new
  sock.bind(local_ip, 0)
  msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
  2.times { sock.send(msg, 0, '239.255.255.250', 1900) }
  stop = Time.now + 4
  while (left = stop - Time.now) > 0 && IO.select([sock], nil, nil, left)
    data, from = sock.recvfrom(4096)
    found[from[3]] << data
  end
  found
rescue SystemCallError => e
  puts "  (ricerca UPnP non riuscita: #{e.message})"
  found || {}
ensure
  sock.close if sock
end

# Scarica una descrizione UPnP solo se sta sullo stesso IP che ha risposto.
def fetch_description(url, ip)
  m = url.match(%r{\Ahttp://([\d.]+):(\d+)(/\S*)\z})
  return nil unless m && m[1] == ip
  Timeout.timeout(5) do
    Socket.tcp(ip, m[2].to_i, connect_timeout: 2) do |s|
      s.write("GET #{m[3]} HTTP/1.0\r\nHost: #{ip}:#{m[2]}\r\n\r\n")
      (s.read(60_000) || '').force_encoding('UTF-8').scrub('?').split(/\r?\n\r?\n/, 2)[1]
    end
  end
rescue SystemCallError, Timeout::Error, SocketError
  nil
end

PAGE = <<'HTML'
<!DOCTYPE html><html lang="it"><head><meta charset="utf-8"><title>Diagnosi TV</title>
<style>body{background:#101418;color:#f2f2f2;font:26px sans-serif;margin:40px}h1{font-size:40px;margin:0 0 10px}
#s{color:#7fe0a0;margin-bottom:16px}pre{font:18px monospace;white-space:pre-wrap;word-wrap:break-word}</style></head><body>
<h1>Diagnosi TV</h1><div id="s">Analisi in corso...</div>
<div>Ora premi sul telecomando: frecce, OK, Play, Pausa, CH+, CH-, tasti colorati. INDIETRO per ultimo.</div>
<pre id="o"></pre>
<script>
(function(){
  var r={}, timer;
  function attempt(k,f){try{r[k]=f();}catch(e){r[k]='errore: '+e.message;}}
  function clean(t){return String(t).slice(0,300);}
  function send(){
    document.getElementById('o').textContent=JSON.stringify(r,null,1);
    var x=new XMLHttpRequest();x.open('POST','/report',true);
    x.onload=function(){document.getElementById('s').textContent=x.status===200?'Dati ricevuti dal Mac.':'Invio non riuscito: fotografa lo schermo.';};
    x.onerror=function(){document.getElementById('s').textContent='Invio non riuscito: fotografa lo schermo.';};
    x.send(JSON.stringify(r));
  }
  attempt('userAgent',function(){return navigator.userAgent;});
  attempt('schermo',function(){return screen.width+'x'+screen.height+' finestra '+innerWidth+'x'+innerHeight+' dpr '+devicePixelRatio;});
  attempt('lingua',function(){return navigator.language;});
  attempt('funzioni',function(){return{fetch:!!window.fetch,promise:!!window.Promise,wasm:!!window.WebAssembly,indexedDB:!!window.indexedDB,
    serviceWorker:'serviceWorker' in navigator,mse:!!window.MediaSource,eme:!!navigator.requestMediaKeySystemAccess,cssGrid:!!(window.CSS&&CSS.supports&&CSS.supports('display','grid'))};});
  attempt('localStorage',function(){localStorage.setItem('tvcheck','1');var ok=localStorage.getItem('tvcheck')==='1';localStorage.removeItem('tvcheck');return ok;});
  attempt('video',function(){var v=document.createElement('video'),o={},t={
    hls:'application/vnd.apple.mpegurl',mpegts:'video/mp2t',mkv:'video/x-matroska',h264:'video/mp4; codecs="avc1.640028"',
    hevc:'video/mp4; codecs="hvc1.1.6.L153.B0"',vp9:'video/webm; codecs="vp9"',av1:'video/mp4; codecs="av01.0.08M.08"',
    aac:'audio/mp4; codecs="mp4a.40.2"',ac3:'audio/mp4; codecs="ac-3"',eac3:'audio/mp4; codecs="ec-3"',mp2:'audio/mpeg'};
    for(var k in t)o[k]=(v.canPlayType(t[k])||'no')+(window.MediaSource?' / MSE '+MediaSource.isTypeSupported(t[k]):'');return o;});
  // Solo i nomi delle funzioni del sistema: non vengono eseguite.
  attempt('funzioniSistema',function(){var n=[],p=window;while(p&&p!==Object.prototype){n=n.concat(Object.getOwnPropertyNames(p));p=Object.getPrototypeOf(p);}
    return n.filter(function(k,i){return /hisense|vidaa|omi_|jhk|hiBrowser/i.test(k)&&n.indexOf(k)===i;}).sort();});
  // Eccezione: queste letture senza parametri. Gli identificativi univoci sono esclusi.
  r.sistema={};
  ['Hisense_GetBrand','Hisense_GetModelName','Hisense_GetFirmWareVersion','Hisense_GetOSVersion','Hisense_GetApiVersion','Hisense_GetCountryCode',
   'Hisense_GetChipSetName','Hisense_GetChromiumVersion','Hisense_GetPanelResolution','Hisense_GetResolution','Hisense_GetNetType',
   'Hisense_GetSupportForHDR','Hisense_GetSupportForDolbyAtmos','Hisense_GetTunerSupport','Hisense_GetIsHotelMode','Hisense_GetWolEnable',
   'Hisense_GetAdTargetEnable','Hisense_GetEulaAdEnable'].forEach(function(k){
    if(typeof window[k]==='function'){try{r.sistema[k]=clean(window[k]());}catch(e){r.sistema[k]='errore: '+e.message;}}});
  // Pubblicita' mirata: segnaliamo solo SE un identificativo esiste, mai il suo valore.
  if(typeof window.Hisense_GetAdsID==='function'){try{r.sistema.adIdPresente=String(window.Hisense_GetAdsID()||'').length>0;}catch(e){r.sistema.adIdPresente='errore';}}
  r.tasti=[];
  document.addEventListener('keydown',function(e){
    var code=e.keyCode||e.which;
    // Impedisce lo scorrimento della pagina cosi' le frecce vengono registrate. INDIETRO resta libero.
    if(code!==8&&code!==461&&code!==10009)e.preventDefault();
    var k=code+' '+(e.key||'');
    if(r.tasti.indexOf(k)<0&&r.tasti.length<80)r.tasti.push(k);
    document.getElementById('s').textContent='Tasti registrati: '+r.tasti.length+' - premi INDIETRO per ultimo';
    clearTimeout(timer);timer=setTimeout(send,500);
  },true);
  send();
})();
</script></body></html>
HTML

def reply(client, status, type, body)
  client.write("HTTP/1.1 #{status}\r\nContent-Type: #{type}; charset=utf-8\r\n" \
               "Content-Length: #{body.bytesize}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n#{body}")
end

def handle(client, save)
  Timeout.timeout(10) do
    verb, path = client.gets("\n", 4096).to_s.split
    length = 0
    while (line = client.gets("\n", 8192)) && line.strip != ''
      length = line.split(':', 2)[1].to_i if line =~ /\Acontent-length:/i
    end
    if verb == 'GET' && path == '/'
      reply(client, '200 OK', 'text/html', PAGE)
    elsif verb == 'POST' && path == '/report' && length.between?(1, 200_000)
      save.call(JSON.parse(client.read(length).force_encoding('UTF-8')), client.peeraddr(false)[3])
      reply(client, '200 OK', 'text/plain', 'ok')
    else
      reply(client, '404 Not Found', 'text/plain', 'no')
    end
  end
rescue SystemCallError, IOError, Timeout::Error, JSON::ParserError => e
  puts "  (richiesta ignorata: #{e.class})"
ensure
  client.close
end

local = Socket.getifaddrs.select { |i| i.addr && i.addr.ipv4_private? && i.netmask }
iface = local.find { |i| i.addr.ip_address.start_with?('172.20.10.') } || local.first
abort 'Nessuna rete locale trovata: collega il Mac all\'hotspot.' unless iface
me = iface.addr.ip_address
net = IPAddr.new("#{me}/#{iface.netmask.ip_address}")
# Mai piu' di una /24 attorno al Mac.
net = IPAddr.new("#{me}/24") if net.to_range.first(257).size > 256
target = ARGV[0]
if target
  begin
    abort 'L\'IP deve appartenere alla rete locale del Mac.' unless net.include?(IPAddr.new(target))
  rescue IPAddr::Error
    abort 'IP non valido.'
  end
end

lines = ["Diagnosi TV - #{Time.now.iso8601}"]
say = lambda { |t| t = redact(t); puts t; lines << t }

puts 'Cerco dispositivi sulla rete locale (fino a un minuto)...'
seen = ssdp(me)
hosts = target ? [target] : net.to_range.map(&:to_s)[1..-2] - [me]
open_ports = Hash.new { |h, k| h[k] = [] }
lock = Mutex.new
jobs = Queue.new
hosts.product(PORTS.keys).each { |j| jobs << j }
Array.new(48) do
  Thread.new do
    loop do
      ip, port = begin
        jobs.pop(true)
      rescue ThreadError
        break
      end
      lock.synchronize { open_ports[ip] << port } if open_port?(ip, port)
    end
  end
end.each(&:join)

devices = (open_ports.keys | (seen.keys & hosts)).sort_by { |i| IPAddr.new(i).to_i }
say.call('Nessun dispositivo ha risposto (la TV e\' accesa? L\'hotspot potrebbe isolare i dispositivi).') if devices.empty?
devices.each do |ip|
  say.call("\n== #{ip}")
  open_ports[ip].sort.each { |p| say.call("  porta #{p} aperta: #{PORTS[p]}") }
  replies = seen.key?(ip) ? seen[ip] : []
  replies.map { |d| d[/^SERVER:\s*(.+?)\r?$/i, 1] }.compact.uniq.each { |s| say.call("  server: #{s}") }
  replies.map { |d| d[/^LOCATION:\s*(\S+)/i, 1] }.compact.uniq.first(8).each do |url|
    xml = fetch_description(url, ip)
    next unless xml
    %w[friendlyName manufacturer modelName modelDescription modelNumber].each do |tag|
      value = xml[%r{<#{tag}>(.*?)</#{tag}>}m, 1]
      say.call("  #{tag}: #{value.strip}") if value && !value.strip.empty?
    end
    xml.scan(%r{<serviceType>(.*?)</serviceType>}m).flatten.uniq.each { |s| say.call("  servizio: #{s}") }
  end
end

pages = {}
write = lambda do
  body = pages.map { |ip, d| "\n== Browser di #{ip}\n#{redact(JSON.pretty_generate(d))}" }
  File.write(REPORT, (lines + body).join("\n") + "\n")
end
write.call

begin
  server = TCPServer.new(me, HTTP_PORT)
rescue SystemCallError => e
  abort "Porta #{HTTP_PORT} non disponibile (#{e.message}). Riprova con: TVCHECK_PORT=8090 ruby tv-check.rb"
end
puts "\n--------------------------------------------------"
puts "Ora apri il browser della TV e scrivi:  http://#{me}:#{HTTP_PORT}"
puts 'Quando hai finito premi Ctrl+C.'
puts "Rapporto: #{REPORT}"
puts '--------------------------------------------------'
save = lambda do |data, ip|
  lock.synchronize { pages[ip] = data; write.call }
  puts "Dati ricevuti da #{ip} (tasti registrati: #{data.is_a?(Hash) ? Array(data['tasti']).size : 0})"
end
begin
  loop { Thread.new(server.accept) { |c| handle(c, save) } }
rescue Interrupt
  puts "\nFinito. Manda in chat il file #{REPORT}"
end
