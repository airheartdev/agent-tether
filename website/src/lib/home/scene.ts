import type { RunState } from './run.ts';
import { fragment, vertex } from './shader.ts';

export interface Point {
	x: number;
	y: number;
}
/** Where things are, in CSS pixels from the canvas's top left corner. */
export interface Layout {
	box: Point & { width: number; height: number };
	/** The middle of the still picture, which the metal replaces. */
	center: Point;
	gaps: { model: Point; tool: Point };
	/** Where a tool call waits for a decision. */
	gate: Point;
	sockets: { model: Point; tool: Point };
	/** The gaps are in the sandbox's bottom wall, not its right one (phones). */
	down: boolean;
}
export interface Scene {
	set(state: RunState): void;
	/** Stops the constant motion, as the reduced motion setting does. */
	settle(on: boolean): void;
	destroy(): void;
}

const UNIFORMS = ['R', 'T', 'D', 'B', 'Q', 'L', 'K', 'S', 'C', 'E', 'F'] as const;
const MAX_RESOLUTION = 2;

class Spring {
	x = 0;
	y = 0;
	tx = 0;
	ty = 0;
	private vx = 0;
	private vy = 0;
	constructor(
		private stiffness: number,
		private damping: number
	) {}
	step(dt: number) {
		// Four small steps keep the spring stable after a slow frame.
		for (let i = 0; i < 4; i++) {
			const h = dt / 4;
			this.vx += ((this.tx - this.x) * this.stiffness - this.vx * this.damping) * h;
			this.vy += ((this.ty - this.y) * this.stiffness - this.vy * this.damping) * h;
			this.x += this.vx * h;
			this.y += this.vy * h;
		}
	}
	jump() {
		this.x = this.tx;
		this.y = this.ty;
		this.vx = this.vy = 0;
	}
}

function compile(gl: WebGLRenderingContext): WebGLProgram | undefined {
	const program = gl.createProgram();
	for (const [type, source] of [
		[gl.VERTEX_SHADER, vertex],
		[gl.FRAGMENT_SHADER, fragment]
	] as const) {
		const shader = gl.createShader(type);
		if (!shader) return;
		gl.shaderSource(shader, source);
		gl.compileShader(shader);
		gl.attachShader(program, shader);
	}
	gl.bindAttribLocation(program, 0, 'a');
	gl.linkProgram(program);
	return gl.getProgramParameter(program, gl.LINK_STATUS) ? program : undefined;
}

/**
 * Draws the metal. Returns nothing when the browser cannot, and the page keeps its
 * still picture. It draws only while the canvas is on screen.
 */
export function createScene(canvas: HTMLCanvasElement, layout: () => Layout, lost: () => void): Scene | undefined {
	const gl = canvas.getContext('webgl', { antialias: false, failIfMajorPerformanceCaveat: true });
	const program = gl && compile(gl);
	if (!gl || !program) return;
	gl.useProgram(program);
	gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
	gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
	gl.enableVertexAttribArray(0);
	gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
	const u = Object.fromEntries(UNIFORMS.map((name) => [name, gl.getUniformLocation(program, name)])) as Record<
		(typeof UNIFORMS)[number],
		WebGLUniformLocation | null
	>;

	const reduced = matchMedia('(prefers-reduced-motion: reduce)');
	let settled = false;
	const drop = new Spring(70, 14);
	const pointer = new Spring(34, 9);
	const slack = new Spring(26, 4.2);
	const balls = new Float32Array(32);
	let state: RunState | undefined;
	let radius = 0;
	let thinking = 0;
	let phase = 0;
	const bead = { at: 0, height: 0 };
	let hover: Point | undefined;
	let frame = 0;
	let last = 0;

	// The resolution drops when frames are slow, and goes back up if that did not help:
	// then something other than the number of pixels is the limit.
	let resolution = Math.min(Math.max(devicePixelRatio, 1.5), MAX_RESOLUTION);
	// When even that leaves a few frames a second, as with WebGL drawn in software, the
	// metal would hold up the page's controls, so the still picture takes its place.
	const pace = { total: 0, frames: 0, before: 0, slow: 0, settled: false };
	/** Times one drawing. Frames also come slowly when the browser holds them back. */
	function drawingTakes() {
		const from = performance.now();
		gl!.drawArrays(gl!.TRIANGLES, 0, 3);
		gl!.readPixels(0, 0, 1, 1, gl!.RGBA, gl!.UNSIGNED_BYTE, new Uint8Array(4));
		return performance.now() - from;
	}
	function adapt(ms: number) {
		if (pace.settled) return;
		pace.total += ms;
		pace.frames++;
		if (pace.frames < 50 && pace.total < 1500) return;
		const mean = pace.total / pace.frames;
		pace.total = pace.frames = 0;
		pace.slow = mean > 80 && drawingTakes() > 50 ? pace.slow + 1 : 0;
		if (pace.slow === 2) {
			giveUp();
		} else if (pace.slow) {
			resolution = 1;
		} else if (pace.before && mean > pace.before * 0.9) {
			resolution += 0.25;
			pace.settled = true;
		} else if (mean > 20 && resolution > 1) {
			pace.before = mean;
			resolution = Math.max(1, resolution - 0.25);
		} else {
			pace.settled = true;
		}
	}

	let place = layout();
	const scale = () => Math.min(place.box.width / 770, place.box.height / 470) * (place.down ? 1.1 : 1.2);

	function aim(c: Point, s: number) {
		const gap = state?.gap && place.gaps[state.gap];
		if (!gap || state?.place === 'home') {
			drop.tx = c.x + 110 * s;
			drop.ty = c.y;
		} else if (state?.place === 'arrived') {
			drop.tx = place.sockets[state.gap!].x;
			drop.ty = place.sockets[state.gap!].y;
		} else if (state?.place === 'gate') {
			drop.tx = place.gate.x;
			drop.ty = place.gate.y;
		} else {
			drop.tx = gap.x - (place.down ? 0 : 34);
			drop.ty = gap.y - (place.down ? 34 : 0);
		}
	}

	function draw(time: number) {
		frame = requestAnimationFrame(draw);
		const dt = Math.min((time - last) / 1000, 0.034);
		adapt(time - last);
		if (!frame) return;
		last = time;
		place = layout();
		const calm = reduced.matches || settled;
		const c = place.center;
		const s = scale();
		aim(c, s);

		const reach = hover && { x: hover.x - c.x, y: hover.y - c.y };
		const far = reach ? Math.min(1, (150 * s) / (Math.hypot(reach.x / 1.25, reach.y) || 1)) : 0;
		pointer.tx = c.x + (reach?.x ?? 0) * far;
		pointer.ty = c.y + (reach?.y ?? 0) * far;

		const gap = state?.gap && place.gaps[state.gap];
		const size = gap ? 17 : 0;
		if (calm) {
			drop.jump();
			pointer.tx = c.x;
			pointer.ty = c.y;
			pointer.jump();
			radius = size;
			thinking = state?.thinking ? 0.6 : 0;
			bead.height = 0;
		} else {
			drop.step(dt);
			pointer.step(dt);
			radius += (size - radius) * Math.min(1, dt * 8);
			thinking += ((state?.thinking ? 1 : 0) - thinking) * Math.min(1, dt * 3);
			phase += dt * (0.45 + 1.7 * thinking);
			if (state?.flow) {
				const way = state.flow === 'out' ? 1 : -1;
				bead.at += way * dt * 1.15;
				if (bead.at > 1.15 || bead.at < -0.15) bead.at = way > 0 ? -0.15 : 1.15;
			}
			bead.height += ((state?.flow ? 4.6 : 0) - bead.height) * Math.min(1, dt * 7);
		}

		const orbit = (angle: number, rx: number, ry: number, rz: number, r: number) => [
			c.x + Math.cos(angle) * rx * s,
			c.y + Math.sin(angle) * ry * s,
			Math.sin(angle * 0.9 + 1) * rz * s,
			r * s
		];
		const body = [
			[c.x - 52 * s, c.y + 6 * s, 0, 104 * s],
			[c.x + 62 * s, c.y - 4 * s, 0, 100 * s],
			orbit(phase * 0.7, 138, 58 + 12 * thinking, 60, 58),
			orbit(phase * 0.5 + 2.1, 150, 52 + 14 * thinking, 70, 52),
			orbit(-phase * 0.6 + 4, 126, 70 + 10 * thinking, 70, 54),
			orbit(-phase * 0.4 + 1, 152, 38 + 20 * thinking, 60, 48),
			orbit(phase * 0.8 + 5, 112, 76 + 10 * thinking, 80, 46),
			[pointer.x, pointer.y, 34 * s, 46 * s]
		];
		body.forEach((ball, i) => {
			// The metal cannot pass the sandbox's wall.
			const margin = ball[3]! + 14 * s;
			const { x, y, width, height } = place.box;
			ball[0] = Math.min(Math.max(ball[0]!, x + margin), x + width - margin);
			ball[1] = Math.min(Math.max(ball[1]!, y + margin), y + height - margin);
			balls.set(ball, i * 4);
		});

		// The tether is two curves that meet in the gap. Its direction there trails the
		// drop, so it has slack and never kinks.
		const q = gap ?? c;
		const outside = gap && (place.down ? drop.y > gap.y : drop.x > gap.x);
		const middle = outside ? q : drop;
		const length = Math.hypot(q.x - c.x, q.y - c.y) || 1;
		const root = {
			x: c.x + ((q.x - c.x) / length) * 112 * s,
			y: c.y + ((q.y - c.y) / length) * (place.down ? 78 : 84) * s
		};
		const taut = gap && radius > 2 && Math.hypot(drop.x - root.x, drop.y - root.y) > 24 * s;
		const from = outside ? q : root;
		const straight = place.down ? Math.PI / 2 : 0;
		const angle = Math.atan2(drop.y - from.y, drop.x - from.x);
		slack.tx = straight + (angle - straight) * (outside ? 0.45 : 0.25);
		if (calm) slack.jump();
		else {
			slack.tx += Math.sin(time * 0.0017) * 0.07;
			slack.step(dt);
		}
		const ux = Math.cos(slack.x);
		const uy = Math.sin(slack.x);
		const near = Math.hypot(middle.x - root.x, middle.y - root.y) * 0.52;
		const away = Math.hypot(drop.x - middle.x, drop.y - middle.y) * 0.5;

		const width = Math.round(canvas.clientWidth * resolution);
		const height = Math.round(canvas.clientHeight * resolution);
		if (canvas.width !== width || canvas.height !== height) {
			canvas.width = width;
			canvas.height = height;
			gl!.viewport(0, 0, width, height);
		}
		gl!.uniform2f(u.R, width, height);
		gl!.uniform1f(u.D, resolution);
		gl!.uniform1f(u.S, s);
		gl!.uniform1f(u.T, phase);
		gl!.uniform1f(u.K, thinking);
		gl!.uniform4fv(u.B, balls);
		gl!.uniform4f(u.Q, drop.x, drop.y, 0, radius);
		gl!.uniform4f(u.L, middle.x, middle.y, 0, taut ? 1 : 0);
		gl!.uniform4f(u.C, middle.x - ux * near, middle.y - uy * near, middle.x + ux * away + 0.01, middle.y + uy * away + 0.01);
		gl!.uniform2f(u.E, root.x, root.y);
		gl!.uniform2f(u.F, bead.at, bead.height);
		gl!.drawArrays(gl!.TRIANGLES, 0, 3);
	}

	const start = () => {
		if (frame) return;
		last = performance.now();
		pace.total = pace.frames = 0;
		frame = requestAnimationFrame(draw);
	};
	const stop = () => {
		cancelAnimationFrame(frame);
		frame = 0;
	};
	function giveUp() {
		stop();
		seen.disconnect();
		lost();
	}
	// A hidden tab gets no frames. Its pause is not a slow frame.
	const wake = () => {
		last = performance.now();
		pace.total = pace.frames = 0;
	};
	const listeners = new AbortController();
	const { signal } = listeners;
	addEventListener(
		'pointermove',
		(event) => {
			if (event.pointerType === 'touch') return;
			const r = canvas.getBoundingClientRect();
			const y = event.clientY - r.top;
			hover = y > -40 && y < r.height + 40 ? { x: event.clientX - r.left, y } : undefined;
		},
		{ signal, passive: true }
	);
	document.documentElement.addEventListener('pointerleave', () => (hover = undefined), { signal });
	const home = () => {
		place = layout();
		aim(place.center, scale());
		drop.jump();
		Object.assign(pointer, { tx: place.center.x, ty: place.center.y });
		pointer.jump();
	};
	addEventListener('resize', home, { signal });
	document.addEventListener('visibilitychange', wake, { signal });
	canvas.addEventListener('webglcontextlost', giveUp, { signal });
	const seen = new IntersectionObserver(([entry]) => (entry?.isIntersecting ? start() : stop()));
	home();
	seen.observe(canvas);

	return {
		set(next) {
			if (next.flow && next.flow !== state?.flow) bead.at = next.flow === 'out' ? -0.15 : 1.15;
			state = next;
		},
		settle(on) {
			settled = on;
		},
		destroy() {
			stop();
			seen.disconnect();
			listeners.abort();
			gl.getExtension('WEBGL_lose_context')?.loseContext();
		}
	};
}
