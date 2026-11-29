self.addEventListener("push",event=>{
 let data={title:"GYM MANAGEMENT",body:"وصلت قائمة تحاليل جديدة",url:"/"};
 try{if(event.data)data={...data,...event.data.json()}}catch{}
 event.waitUntil(self.registration.showNotification(data.title,{body:data.body,icon:"/icon.svg",badge:"/icon.svg",data:{url:data.url||"/"},tag:"lab-daily-list-"+Date.now(),renotify:true}));
});
self.addEventListener("notificationclick",event=>{
 event.notification.close();
 const target=new URL(event.notification.data?.url||"/",self.location.origin).href;
 event.waitUntil(clients.matchAll({type:"window",includeUncontrolled:true}).then(list=>{
  for(const client of list){if("focus" in client)return client.navigate(target).then(c=>c&&c.focus())}
  return clients.openWindow(target);
 }));
});
