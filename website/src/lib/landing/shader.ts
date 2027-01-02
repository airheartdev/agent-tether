/**
 * The metal: a signed distance field (eight soft-joined balls, a drop and the tether
 * between them), lit by a procedural studio. Lengths are CSS pixels.
 *
 * R canvas size in device pixels, D device pixels per CSS pixel, S scale, T time,
 * K how much the agent is thinking (ripples and oil-film color), B the balls (x, y, z, radius),
 * Q the drop, L the sandbox gap (w: the tether is on), C the tether's control points,
 * E where it leaves the body, F the bead on it (position, height).
 */
export const vertex = `attribute vec2 a;
void main() {
	gl_Position = vec4(a, 0, 1);
}`;

export const fragment = `precision highp float;
uniform vec2 R;
uniform float T,D,K,S;
uniform vec4 B[8];
uniform vec4 Q;
uniform vec4 L;
float sm(float a,float b,float k){
	float h=max(k-abs(a-b),0.)/k;
	return min(a,b)-h*h*h*k/6.;
}
uniform vec4 C;
uniform vec2 E;
uniform vec2 F;
vec2 TH;
vec2 bz(vec2 p,vec2 A,vec2 M,vec2 Z){
	vec2 a=M-A,b=A-2.*M+Z,c=a*2.,d=A-p;
	float bb=max(dot(b,b),.001),kk=1./bb,kx=kk*dot(a,b),ky=kk*(2.*dot(a,a)+dot(d,b))/3.,kz=kk*dot(d,a),P=ky-kx*kx,P3=P*P*P,q=kx*(2.*kx*kx-3.*ky)+kz,h=q*q+4.*P3;
	if(h>=0.){
		h=sqrt(h);
		vec2 x=(vec2(h,-h)-q)/2.,uv=sign(x)*pow(abs(x),vec2(1./3.));
		float t=clamp(uv.x+uv.y-kx,0.,1.);
		vec2 o=d+(c+b*t)*t;
		return vec2(length(o),t);
	}
	float z=sqrt(-P),v=acos(clamp(q/(P*z*2.),-1.,1.))/3.,m=cos(v),n=sin(v)*1.732050808;
	vec2 t=clamp(vec2(m+m,-n-m)*z-kx,0.,1.);
	vec2 o=d+(c+b*t.x)*t.x,w=d+(c+b*t.y)*t.y;
	float g=dot(o,o),l=dot(w,w);
	return g<l?vec2(sqrt(g),t.x):vec2(sqrt(l),t.y);
}
float rad(float u){
	float r=mix(34.*S,4.6,smoothstep(-.06,.34,u));
	r=mix(r,3.4,smoothstep(.34,.7,u));
	r+=5.5*smoothstep(.84,1.,u);
	float q=(u-F.x)*9.;
	return r+F.y*exp(-q*q);
}
vec2 teth(vec2 p){
	vec2 a=bz(p,E,C.xy,L.xy),b=bz(p,L.xy,C.zw,Q.xy);
	float ra=rad(a.y*.5),rb=rad(.5+b.y*.5);
	return a.x-ra<b.x-rb?vec2(a.x,ra):vec2(b.x,rb);
}
float map(vec3 p){
	float d=1e4;
	for(int i=0;i<8;i++)d=sm(d,length(p-B[i].xyz)-B[i].w,92.*S);
	vec3 q=p/S;
	float A=(2.4+2.2*K)*S;
	d+=K*3.4*S*sin(length(p.xy-B[0].xy-vec2(50.*S,0.))*.085/S-T*3.2);
	d+=A*sin(q.x*.031+T*1.1)*sin(q.y*.034-T*.9)*sin(q.z*.030+T*.7);
	d+=A*.32*sin(q.x*.071-T*1.6+q.y*.05)*sin(q.y*.066+q.z*.06+T*1.3);
	if(Q.w>.5){
		if(L.w>.5)d=sm(d,length(vec2(TH.x,p.z))-TH.y,58.*S);
		d=sm(d,length(p-Q.xyz)-Q.w,16.);
	}
	return d;
}
float h(vec2 p){
	return sin(p.x)*sin(p.y);
}
vec3 env(vec3 r){
	float u=-r.y;
	r.x+=.12*h(r.yz*3.+T*.2);
	u+=.10*h(r.xz*2.6-T*.16);
	float v=mix(.10,.46,smoothstep(-.95,-.15,u));
	v=mix(v,.03,smoothstep(-.22,-.05,u)*(1.-smoothstep(.02,.16,u)));
	v=mix(v,1.06,smoothstep(.10,.34,u));
	v=mix(v,.30,smoothstep(.50,.72,u));
	v=mix(v,.95,smoothstep(.80,.97,u));
	v+=.85*smoothstep(.10,.02,abs(r.x-.62+u*.18))*smoothstep(-.5,.1,u);
	v+=.5*smoothstep(.06,.01,abs(r.x+.70-u*.1))*smoothstep(-.7,-.1,u);
	v*=1.-.45*smoothstep(.2,.9,abs(r.x))*step(u,.1);
	return v*mix(vec3(.90,.95,1.),vec3(1.,.985,.96),smoothstep(-.3,.6,u));
}
void main(){
	vec2 p=vec2(gl_FragCoord.x,R.y-gl_FragCoord.y)/D;
	TH=vec2(1e4,0.);
	vec2 lo=min(min(E,Q.xy),min(C.xy,C.zw))-50.,hi=max(max(E,Q.xy),max(C.xy,C.zw))+50.;
	if(Q.w>.5&&L.w>.5&&all(greaterThan(p,lo))&&all(lessThan(p,hi)))TH=teth(p);
	float fl=1e4;
	for(int i=0;i<8;i++)fl=sm(fl,length(p-B[i].xy)-B[i].w,92.*S);
	bool near=fl<26.*S||TH.x-TH.y<26.||(Q.w>.5&&length(p-Q.xy)-Q.w<20.);
	float z=230.*S,m=1e4,d;
	bool hit=false;
	vec3 q,qm=vec3(p,0.);
	if(near)for(int i=0;i<72;i++){
		q=vec3(p,z);
		d=map(q);
		if(d<m){
			m=d;
			qm=q;
		}
		if(d<.06){
			hit=true;
			break;
		}
		z-=max(d*.8,.06);
		if(z<-230.*S)break;
	}
	float sh=0.;
	if(!hit){
		float s=1e4;
		vec2 o=p-vec2(8.,30.)*S;
		for(int i=0;i<8;i++)s=sm(s,length(o-B[i].xy)-B[i].w,92.*S);
		sh=.34*smoothstep(46.*S,-30.*S,s);
		if(Q.w>.5){
			sh=max(sh,.26*smoothstep(18.,-10.,length(p-Q.xy-vec2(2.,9.))-Q.w));
			if(L.w>.5&&TH.x<60.){
				vec2 k=teth(p-vec2(2.,11.));
				sh=max(sh,.20*smoothstep(11.,-3.,k.x-k.y));
			}
		}
	}
	float a=hit?1.:smoothstep(1.3,.1,m);
	if(!hit)q=qm;
	vec3 c=vec3(0.);
	if(a>0.){
		vec2 h0=TH,hx=h0,hy=h0;
		if(h0.x<110.){
			hx=teth(p+vec2(.6,0.));
			hy=teth(p+vec2(0.,.6));
		}
		float m0=map(q);
		TH=hx;
		float mx=map(q+vec3(.6,0,0));
		TH=hy;
		float my=map(q+vec3(0,.6,0));
		TH=h0;
		vec3 n=normalize(vec3(mx-m0,my-m0,map(q+vec3(0,0,.6))-m0));
		float nz=max(n.z,0.);
		vec3 r=reflect(vec3(0,0,-1),n);
		c=env(r);
		if(L.w>.5){
			float th=smoothstep(14.,3.,TH.y)*smoothstep(TH.y+3.,TH.y,TH.x);
			c=mix(c,vec3(mix(.05,.98,smoothstep(-.35,.75,-n.y)))+.5*smoothstep(.55,.8,-n.y)*smoothstep(1.,.8,-n.y),.8*th);
		}
		float fr=pow(1.-nz,1.5);
		vec3 film=.5+.5*cos(6.2832*(vec3(0.,.33,.67)+nz*1.35-r.y*.55+r.x*.3+T*.06));
		float w=(.07+.62*K)*(.45+.55*fr);
		c=mix(c,(c*.85+.22)*(film*.95+.5),w);
		c*=.78+.22*nz;
		c=c/(1.+.12*c);
	}
	gl_FragColor=vec4(clamp(c,0.,1.)*a,a+sh*(1.-a));
}`;
