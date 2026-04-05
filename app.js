const express = require('express');
const session = require('express-session');
const { error } = require('node:console');
const nodemailer = require('nodemailer');
require('dotenv').config();

const app = express();
app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended:true }));
app.use(session(
    {
        secret: process.env.SESSION_SECRET,
        resave:false,
        saveUninitialized: true,
        cookie : { maxAge: 10*60*1000 }
    }
));

// nodemailer setup:
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

//create 6-digit otp
function generateOTP(){
    return Math.floor(100000 +Math.random() * 900000).toString();
}

// Routes
app.get('/login',(req,res)=>{
    res.render('login',{ error:null });
});


//send otp
app.post('/login', async (req,res)=>{
    const { email } = req.body;
    if(!email){
        return res.render('login',{error: 'Email is required'});
    }

    const otp = generateOTP();
    const expiry = Date.now() + 5*60*1000; // 5 min expiry time

    //store in session
    req.session.otp = otp;
    req.session.otpExpiry = expiry;
    req.session.email = email;

    //send mail
    try{
        await transporter.sendMail({
            from:process.env.EMAIL_USER,
            to:email,
            subject:'Your OTP Code.',
            html: `<h2>Your OTP is: <strong>${otp}</strong></h2><p>Valid for 5 minutes.</p>`
        });
        res.redirect('/verify-otp');
    }catch(err){
        console.log(err);
        res.render('verify-otp',{error:null,email:req.session.email});
    }
});

//verify-otp
app.get('/verify-otp',(req,res)=>{
    if(!req.session.email){
        return res.redirect('/login');
    }
    res.render('verify-otp', {error:null,email:req.session.email});
});

app.post('/verify-otp',(req,res)=>{
    const {otp} = req.body;
    const {otp:sessionOtp, otpExpiry} =req.session;

    if(!sessionOtp) return res.redirect('/login');

    if(Date.now() > otpExpiry){
        return res.render('verify-otp', {error: 'OTP expired. Please login again.', email:req.session.email});
    }

    if(otp !== sessionOtp){
        return res.render('verify-otp',{error:'Invalid OTP. Try again.', email: req.session.email});
    }

    //otp verified - clear otp
    req.session.otp = null;
    req.session.otpExpiry = null;
    req.session.isAuthenticated = true ;

    res.redirect('/dashboard');
})

//dashboard
app.get('/dashboard',(req,res)=>{
    if(!req.session.isAuthenticated) return res.redirect('/login');
    res.render('dashboard',{email: req.session.email});
})

// GET /logout
app.get('/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/login');
});

app.listen(process.env.PORT, ()=>{
    console.log(`Server running on http://localhost:${process.env.PORT}`);
})