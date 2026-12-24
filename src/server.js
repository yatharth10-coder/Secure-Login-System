'use strict';
const {loadConfig}=require('./config');
const {createApp}=require('./app');
try {
  const config=loadConfig();
  const {app,close}=createApp(config);
  const server=app.listen(config.port,config.host,()=>console.log('Secure Login System running at '+config.origin));
  server.on('error',()=>{console.error('Could not start server. Check your port and configuration.');close();process.exitCode=1;});
  const stop=()=>server.close(()=>{close();process.exit(0);});
  process.once('SIGINT',stop);process.once('SIGTERM',stop);
} catch(e) {
  console.error('Startup failed: '+e.message);process.exitCode=1;
}
